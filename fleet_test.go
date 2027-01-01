package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestFrameRoundTrip(t *testing.T) {
	body, err := encodeOpen("secret12", net.ParseIP("198.51.100.8"), 443, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	frame, err := encodeFrame(frameOpen, 7, 1, body)
	if err != nil {
		t.Fatal(err)
	}
	kind, id, seq, payload, ok := decodeFrame(frame)
	if !ok || kind != frameOpen || id != 7 || seq != 1 {
		t.Fatalf("frame = %d %d %d %v", kind, id, seq, ok)
	}
	key, real, port, host, ok := decodeOpen(payload)
	if !ok || key != "secret12" || !real.Equal(net.ParseIP("198.51.100.8")) || port != 443 || host != "example.com" {
		t.Fatalf("open = %s %v %d %s %v", key, real, port, host, ok)
	}
}

func TestFleetProxiesAndGuards(t *testing.T) {
	f, err := openFleet(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	loc, err := f.addLocation("فرانکفورت", "203.0.113.10", "abroad")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.addLocation("تکراری", "203.0.113.10", "abroad"); err == nil {
		t.Fatal("duplicate location accepted")
	}
	tun, err := f.addTunnel("اصلی", loc.ID, "192.0.2.10", "secret12")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.deleteLocation(loc.ID); err == nil {
		t.Fatal("location with tunnel was deleted")
	}
	echo := newEcho(t)
	f.dialOverride = func(host string, port int) (net.Conn, error) {
		return net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	}
	p1, err := f.addProxy("وب", tun.ID, freePort(t))
	if err != nil {
		t.Fatal(err)
	}
	p2, err := f.addProxy("تلگرام", tun.ID, freePort(t))
	if err != nil {
		t.Fatal(err)
	}
	if p1.Port == p2.Port {
		t.Fatal("ports match")
	}
	if _, err := f.addProxy("تکراری", tun.ID, p1.Port); err == nil {
		t.Fatal("duplicate port accepted")
	}
	if err := f.startProxy(p1.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.startProxy(p2.ID); err != nil {
		t.Fatal(err)
	}
	view := f.snapshot()
	if len(view.Proxies) != 2 || !view.Proxies[0].Running || !view.Proxies[1].Running {
		t.Fatalf("proxies = %+v", view.Proxies)
	}
	if view.Proxies[0].URL != "socks://127.0.0.1:"+strconv.Itoa(p1.Port) {
		t.Fatalf("url = %s", view.Proxies[0].URL)
	}
	got := socksExchange(t, "127.0.0.1:"+strconv.Itoa(p1.Port), echo.addr)
	if got != "pong" {
		t.Fatalf("socks = %q", got)
	}
	if err := f.deleteTunnel(tun.ID); err == nil {
		t.Fatal("tunnel with proxy was deleted")
	}
	if err := f.stopProxy(p2.ID); err != nil {
		t.Fatal(err)
	}
	view = f.snapshot()
	for _, item := range view.Proxies {
		if item.ID == p2.ID && item.Running {
			t.Fatal("stopped proxy still running")
		}
		if item.ID == p1.ID && !item.Running {
			t.Fatal("other proxy stopped")
		}
	}
}

func TestFleetCoreSelection(t *testing.T) {
	dir := t.TempDir()
	f, err := openFleet(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.snapshot().Core; got != coreICMP {
		t.Fatalf("default core = %q, want %q", got, coreICMP)
	}
	if err := f.setCore("bogus"); err == nil {
		t.Fatal("invalid core accepted")
	}
	if err := f.setCore(coreXDP); err != nil {
		t.Fatal(err)
	}
	if got := f.snapshot().Core; got != coreXDP {
		t.Fatalf("core after switch = %q, want %q", got, coreXDP)
	}
	if f.eng.core != coreXDP {
		t.Fatalf("engine core not swapped: %q", f.eng.core)
	}
	f.Close()

	// The selection must survive a restart.
	f2, err := openFleet(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f2.Close)
	if got := f2.snapshot().Core; got != coreXDP {
		t.Fatalf("core after reload = %q, want %q", got, coreXDP)
	}
}

func TestTunnelCarriesBytes(t *testing.T) {
	echo := newEcho(t)
	host, portText, _ := net.SplitHostPort(echo.addr)
	port, _ := strconv.Atoi(portText)
	server := newEngine(func() acceptSnap {
		return acceptSnap{enabled: true, spoof: net.ParseIP("192.0.2.20"), key: "secret12"}
	}, coreICMP)
	client := newEngine(func() acceptSnap { return acceptSnap{} }, coreICMP)
	t.Cleanup(server.stop)
	t.Cleanup(client.stop)
	client.localIPFn = func(net.IP) (net.IP, error) { return net.ParseIP("198.51.100.8").To4(), nil }
	left := &memCarrier{}
	right := &memCarrier{}
	left.peer = right
	right.peer = left
	left.eng = server
	right.eng = client
	server.carrier = left
	client.carrier = right

	done := make(chan string, 1)
	go func() {
		conn, err := client.dial(net.ParseIP("192.0.2.10"), net.ParseIP("203.0.113.10"), "secret12", host, port)
		if err != nil {
			done <- "dial:" + err.Error()
			return
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("ping")); err != nil {
			done <- "write:" + err.Error()
			return
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			done <- "read:" + err.Error()
			return
		}
		done <- string(buf)
	}()
	select {
	case got := <-done:
		if got != "pong" {
			t.Fatal(got)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("tunnel timed out")
	}
}

type memCarrier struct {
	peer *memCarrier
	eng  *engine
}

func (m *memCarrier) send(pkt []byte, dst net.IP) error {
	wire, raw, ok := parseFrame(pkt)
	if !ok || m.peer == nil || m.peer.eng == nil {
		return errors.New("بسته تست ساخته نشد")
	}
	wire = append(net.IP(nil), wire...)
	raw = append([]byte(nil), raw...)
	go m.peer.eng.onPacket(wire, raw)
	return nil
}

func (m *memCarrier) stop() {}

type echoServer struct{ addr string }

func newEcho(t *testing.T) echoServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 4)
				if _, err := io.ReadFull(conn, buf); err != nil {
					return
				}
				_, _ = conn.Write([]byte("pong"))
			}()
		}
	}()
	return echoServer{addr: ln.Addr().String()}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func socksExchange(t *testing.T, proxy, target string) string {
	t.Helper()
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		t.Fatal(err)
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	req = append(req, p[:]...)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		t.Fatal(err)
	}
	if buf[1] != 0 {
		t.Fatalf("socks status %d", buf[1])
	}
	switch buf[3] {
	case 1:
		if _, err := io.ReadFull(conn, buf[:6]); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("atyp %d", buf[3])
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		t.Fatal(err)
	}
	return string(buf[:4])
}
