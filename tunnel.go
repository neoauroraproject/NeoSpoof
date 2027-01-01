package main

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type carrier interface {
	send(pkt []byte, dst net.IP) error
	stop()
}

// Core selects which transport the spoof engine runs on. Both ends of a tunnel
// must use the same core. coreICMP is the portable raw-socket path; coreXDP is
// the Linux kernel fast-path that keeps the same spoofed packets but parallel
// izes send/receive for much higher bandwidth.
const (
	coreICMP = "icmp"
	coreXDP  = "xdp"
)

func validCore(c string) bool {
	return c == coreICMP || c == coreXDP
}

func normalizeCore(c string) string {
	if validCore(c) {
		return c
	}
	return coreICMP
}

type acceptSnap struct {
	enabled bool
	spoof   net.IP
	key     string
}

type engine struct {
	mu        sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	accept    func() acceptSnap
	carrier   carrier
	startErr  error
	conns     map[uint32]*tconn
	tcpDial   func(network, addr string) (net.Conn, error)
	localIPFn func(net.IP) (net.IP, error)
	core      string
	accepted  atomic.Int64
}

// acceptedCount reports how many incoming tunnels this engine has established
// as the accepting (abroad) side — used as the "connection is live" signal.
func (e *engine) acceptedCount() int64 { return e.accepted.Load() }

func newEngine(accept func() acceptSnap, core string) *engine {
	ctx, cancel := context.WithCancel(context.Background())
	return &engine{
		ctx:    ctx,
		cancel: cancel,
		accept: accept,
		core:   normalizeCore(core),
		conns:  map[uint32]*tconn{},
		tcpDial: func(network, addr string) (net.Conn, error) {
			return net.DialTimeout(network, addr, 10*time.Second)
		},
	}
}

func (e *engine) pathUp() (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.carrier != nil, e.startErr
}

func (e *engine) ensure() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.carrier != nil {
		return nil
	}
	if e.startErr != nil {
		return e.startErr
	}
	c, err := startCarrier(e.ctx, e.core, e.onPacket)
	if err != nil {
		e.startErr = err
		return err
	}
	e.carrier = c
	return nil
}

func (e *engine) stop() {
	e.cancel()
	e.mu.Lock()
	car := e.carrier
	list := make([]*tconn, 0, len(e.conns))
	for _, c := range e.conns {
		list = append(list, c)
	}
	e.mu.Unlock()
	if car != nil {
		car.stop()
	}
	for _, c := range list {
		c.shutdown(false)
	}
}

func (e *engine) dial(spoof, location net.IP, key, host string, port int) (net.Conn, error) {
	if err := e.ensure(); err != nil {
		return nil, err
	}
	spoof = spoof.To4()
	location = location.To4()
	if spoof == nil || location == nil {
		return nil, errInput("آی‌پی تونل نامعتبر است")
	}
	real, err := e.localIP(location)
	if err != nil {
		return nil, errors.New("آی‌پی خروجی این دستگاه پیدا نشد")
	}
	body, err := encodeOpen(key, real, port, host)
	if err != nil {
		return nil, err
	}
	c := newTconn(e, randomID(), spoof, location, key, true)
	if err := e.add(c); err != nil {
		return nil, err
	}
	if err := e.send(spoof, location, frameOpen, c.id, 1, body); err != nil {
		c.shutdown(false)
		return nil, err
	}
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	select {
	case err := <-c.openCh:
		if err != nil {
			c.shutdown(false)
			return nil, err
		}
		return c, nil
	case <-timer.C:
		c.shutdown(false)
		return nil, errors.New("مقصد پاسخ نداد. روی سرور مقصد پذیرش را با همین کلید روشن کنید")
	case <-c.closed:
		return nil, errors.New("تونل بسته شد")
	}
}

func (e *engine) localIP(dst net.IP) (net.IP, error) {
	if e.localIPFn != nil {
		return e.localIPFn(dst)
	}
	return outboundIP(dst)
}

func (e *engine) add(c *tconn) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.conns) >= 256 {
		return errors.New("تعداد اتصال‌های تونل پر است")
	}
	e.conns[c.id] = c
	return nil
}

func (e *engine) drop(id uint32) {
	e.mu.Lock()
	delete(e.conns, id)
	e.mu.Unlock()
}

func (e *engine) send(src, dst net.IP, kind byte, id, seq uint32, payload []byte) error {
	frame, err := encodeFrame(kind, id, seq, payload)
	if err != nil {
		return err
	}
	pkt := craft(src, dst, frame, uint16(seq))
	e.mu.Lock()
	car := e.carrier
	e.mu.Unlock()
	if car == nil {
		return errors.New("مسیر اسپوف آماده نیست")
	}
	return car.send(pkt, dst)
}

func (e *engine) onPacket(wire net.IP, raw []byte) {
	kind, id, seq, payload, ok := decodeFrame(raw)
	if !ok {
		return
	}
	if kind == frameOpen {
		e.mu.Lock()
		_, exists := e.conns[id]
		e.mu.Unlock()
		if exists {
			return
		}
		snap := e.accept()
		e.handleOpen(snap, id, payload)
		return
	}
	e.mu.Lock()
	c := e.conns[id]
	e.mu.Unlock()
	if c == nil {
		return
	}
	switch kind {
	case frameOK:
		c.signalOpen(nil)
	case frameFail:
		msg := string(payload)
		if msg == "" {
			msg = "مقصد اتصال را نپذیرفت"
		}
		c.signalOpen(errors.New(msg))
	case frameAck:
		c.pushAck(seq)
	case frameData:
		c.pushData(seq, payload)
	case frameClose:
		c.shutdown(false)
	}
}

func (e *engine) handleOpen(snap acceptSnap, id uint32, payload []byte) {
	if !snap.enabled || snap.spoof.To4() == nil || !validKey(snap.key) {
		return
	}
	key, real, port, host, ok := decodeOpen(payload)
	if !ok || real == nil {
		return
	}
	fail := ""
	if len(key) != len(snap.key) || subtle.ConstantTimeCompare([]byte(key), []byte(snap.key)) != 1 {
		fail = "کلید تونل یکی نیست"
	}
	if fail != "" {
		_ = e.send(snap.spoof.To4(), real, frameFail, id, 1, []byte(fail))
		return
	}
	tcp, err := e.tcpDial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		_ = e.send(snap.spoof.To4(), real, frameFail, id, 1, []byte("مقصد باز نشد"))
		return
	}
	c := newTconn(e, id, snap.spoof.To4(), real, snap.key, false)
	if err := e.add(c); err != nil {
		tcp.Close()
		_ = e.send(snap.spoof.To4(), real, frameFail, id, 1, []byte("ظرفیت تونل پر است"))
		return
	}
	go func() {
		_, _ = io.Copy(tcp, c)
		_ = tcp.Close()
		c.shutdown(true)
	}()
	go func() {
		_, _ = io.Copy(c, tcp)
		_ = tcp.Close()
		c.shutdown(true)
	}()
	e.accepted.Add(1)
	_ = e.send(snap.spoof.To4(), real, frameOK, id, 1, nil)
}

type tunnelAddr string

func (tunnelAddr) Network() string  { return "spoof" }
func (a tunnelAddr) String() string { return string(a) }

const (
	sndWindow    = 256
	rcvWindow    = 256
	tunnelRTO    = 300 * time.Millisecond
	rcvHighWater = 1 << 20
)

type segment struct {
	seq    uint32
	data   []byte
	sentAt time.Time
}

type tconn struct {
	eng       *engine
	id        uint32
	spoof     net.IP
	peer      net.IP
	buf       *memBuf
	once      sync.Once
	closed    chan struct{}
	openCh    chan error
	aead      cipher.AEAD
	initiator bool

	wmu     sync.Mutex
	smu     sync.Mutex
	scond   *sync.Cond
	unacked []*segment
	sndBase uint32
	sndNext uint32

	rmu     sync.Mutex
	expect  uint32
	reorder map[uint32][]byte
}

func newTconn(e *engine, id uint32, spoof, peer net.IP, key string, initiator bool) *tconn {
	aead, _ := deriveAEAD(key)
	c := &tconn{
		eng:       e,
		id:        id,
		spoof:     spoof,
		peer:      peer,
		aead:      aead,
		initiator: initiator,
		buf:       newMemBuf(),
		closed:    make(chan struct{}),
		openCh:    make(chan error, 1),
		sndBase:   1,
		sndNext:   1,
		expect:    1,
		reorder:   map[uint32][]byte{},
	}
	c.scond = sync.NewCond(&c.smu)
	go c.retransmitLoop()
	return c
}

// sealData encrypts one outbound data chunk; the result is what travels on the
// wire as the frame payload.
func (c *tconn) sealData(seq uint32, plain []byte) []byte {
	var nonce [12]byte
	dataNonce(nonce[:], c.initiator, c.id, seq)
	return c.aead.Seal(nil, nonce[:], plain, nil)
}

// openData decrypts an inbound data frame, using the peer's direction tag. A
// failed authentication returns ok=false and the frame is dropped.
func (c *tconn) openData(seq uint32, sealed []byte) ([]byte, bool) {
	var nonce [12]byte
	dataNonce(nonce[:], !c.initiator, c.id, seq)
	plain, err := c.aead.Open(nil, nonce[:], sealed, nil)
	if err != nil {
		return nil, false
	}
	return plain, true
}

func (c *tconn) signalOpen(err error) {
	select {
	case c.openCh <- err:
	default:
	}
}

func (c *tconn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// pushAck handles a cumulative acknowledgement: the peer has every sequence up
// to and including ack, so those frames leave the send window and free space.
func (c *tconn) pushAck(ack uint32) {
	c.smu.Lock()
	if ack >= c.sndBase && ack < c.sndNext {
		advance := int(ack - c.sndBase + 1)
		if advance > len(c.unacked) {
			advance = len(c.unacked)
		}
		for i := 0; i < advance; i++ {
			c.unacked[i] = nil
		}
		c.unacked = c.unacked[advance:]
		c.sndBase = ack + 1
		if len(c.unacked) > 0 {
			c.unacked[0].sentAt = time.Now()
		}
		c.scond.Broadcast()
	}
	c.smu.Unlock()
}

// pushData accepts an in-window data frame, buffers it for reordering, delivers
// whatever is now contiguous, and replies with a cumulative ACK.
func (c *tconn) pushData(seq uint32, payload []byte) {
	plain, ok := c.openData(seq, payload)
	if !ok {
		// Authentication failed (corrupt or tampered): drop, but re-ack so the
		// peer resends from where we actually are.
		c.rmu.Lock()
		ack := c.expect - 1
		c.rmu.Unlock()
		_ = c.eng.send(c.spoof, c.peer, frameAck, c.id, ack, nil)
		return
	}
	c.rmu.Lock()
	if seq >= c.expect && seq < c.expect+rcvWindow {
		if _, exists := c.reorder[seq]; !exists {
			c.reorder[seq] = plain
		}
		c.deliverLocked()
	}
	ack := c.expect - 1
	c.rmu.Unlock()
	_ = c.eng.send(c.spoof, c.peer, frameAck, c.id, ack, nil)
}

// deliverLocked moves contiguous frames from the reorder buffer into the read
// buffer, stopping at the high-water mark so a slow reader pushes back (the
// reorder buffer is itself capped by rcvWindow). Call with rmu held.
func (c *tconn) deliverLocked() {
	for c.buf.Len() < rcvHighWater {
		data, ok := c.reorder[c.expect]
		if !ok {
			return
		}
		if _, err := c.buf.Write(data); err != nil {
			return
		}
		delete(c.reorder, c.expect)
		c.expect++
	}
}

func (c *tconn) Read(p []byte) (int, error) {
	n, err := c.buf.Read(p)
	if n > 0 {
		c.rmu.Lock()
		before := c.expect
		c.deliverLocked()
		ack := c.expect - 1
		moved := c.expect != before
		c.rmu.Unlock()
		if moved {
			_ = c.eng.send(c.spoof, c.peer, frameAck, c.id, ack, nil)
		}
	}
	return n, err
}

func (c *tconn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	wrote := 0
	for len(p) > 0 {
		n := frameChunk
		if n > len(p) {
			n = len(p)
		}
		chunk := append([]byte(nil), p[:n]...)
		c.smu.Lock()
		for c.sndNext-c.sndBase >= sndWindow {
			if c.isClosed() {
				c.smu.Unlock()
				return wrote, io.ErrClosedPipe
			}
			c.scond.Wait()
		}
		if c.isClosed() {
			c.smu.Unlock()
			return wrote, io.ErrClosedPipe
		}
		seg := &segment{seq: c.sndNext, sentAt: time.Now()}
		seg.data = c.sealData(seg.seq, chunk)
		c.unacked = append(c.unacked, seg)
		c.sndNext++
		c.smu.Unlock()
		if err := c.eng.send(c.spoof, c.peer, frameData, c.id, seg.seq, seg.data); err != nil {
			return wrote, err
		}
		wrote += n
		p = p[n:]
	}
	return wrote, nil
}

// retransmitLoop resends the whole outstanding window (go-back-N) once the
// oldest unacked frame has waited longer than the retransmit timeout.
func (c *tconn) retransmitLoop() {
	t := time.NewTicker(tunnelRTO / 2)
	defer t.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-t.C:
			c.smu.Lock()
			now := time.Now()
			var pending []*segment
			if len(c.unacked) > 0 && now.Sub(c.unacked[0].sentAt) >= tunnelRTO {
				pending = make([]*segment, len(c.unacked))
				copy(pending, c.unacked)
				for _, seg := range c.unacked {
					seg.sentAt = now
				}
			}
			c.smu.Unlock()
			for _, seg := range pending {
				_ = c.eng.send(c.spoof, c.peer, frameData, c.id, seg.seq, seg.data)
			}
		}
	}
}

// flush waits, up to max, for the outstanding window to drain so data already
// written reaches the peer before the connection closes.
func (c *tconn) flush(max time.Duration) {
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		c.smu.Lock()
		empty := len(c.unacked) == 0
		c.smu.Unlock()
		if empty {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (c *tconn) Close() error {
	c.shutdown(true)
	return nil
}

func (c *tconn) shutdown(notify bool) {
	c.once.Do(func() {
		if notify {
			c.flush(2 * time.Second)
			_ = c.eng.send(c.spoof, c.peer, frameClose, c.id, 0, nil)
		}
		close(c.closed)
		c.smu.Lock()
		c.scond.Broadcast()
		c.smu.Unlock()
		_ = c.buf.Close()
		c.eng.drop(c.id)
	})
}

func (c *tconn) LocalAddr() net.Addr              { return tunnelAddr("spoof") }
func (c *tconn) RemoteAddr() net.Addr             { return tunnelAddr(c.peer.String()) }
func (c *tconn) SetDeadline(time.Time) error      { return nil }
func (c *tconn) SetReadDeadline(time.Time) error  { return nil }
func (c *tconn) SetWriteDeadline(time.Time) error { return nil }

type memBuf struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed bool
	notify chan struct{}
}

func newMemBuf() *memBuf {
	return &memBuf{notify: make(chan struct{}, 1)}
}

func (m *memBuf) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := m.buf.Write(p)
	select {
	case m.notify <- struct{}{}:
	default:
	}
	return n, err
}

func (m *memBuf) Read(p []byte) (int, error) {
	for {
		m.mu.Lock()
		if m.buf.Len() > 0 {
			n, err := m.buf.Read(p)
			m.mu.Unlock()
			return n, err
		}
		if m.closed {
			m.mu.Unlock()
			return 0, io.EOF
		}
		m.mu.Unlock()
		<-m.notify
	}
}

func (m *memBuf) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.buf.Len()
}

func (m *memBuf) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	select {
	case m.notify <- struct{}{}:
	default:
	}
	return nil
}

func randomID() uint32 {
	var b [4]byte
	if _, err := cryptoRand(b[:]); err != nil {
		return uint32(time.Now().UnixNano())
	}
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
