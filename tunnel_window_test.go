package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// jitterCarrier delivers frames asynchronously with random delay (to reorder
// them) and can drop a fraction of data frames, so the windowed transport is
// exercised against reordering, duplicate ACKs and go-back-N retransmission.
type jitterCarrier struct {
	peer      *jitterCarrier
	eng       *engine
	maxDelay  time.Duration
	dropEvery int64
	n         int64
}

func (m *jitterCarrier) send(pkt []byte, dst net.IP) error {
	wire, raw, ok := parseFrame(pkt)
	if !ok || m.peer == nil || m.peer.eng == nil {
		return errors.New("frame build failed")
	}
	if kind, _, _, _, good := decodeFrame(raw); good && kind == frameData && m.dropEvery > 0 {
		atomic.AddInt64(&m.n, 1)
		if mrand.Int63n(m.dropEvery) == 0 {
			return nil // drop; retransmit must recover it
		}
	}
	wire = append(net.IP(nil), wire...)
	raw = append([]byte(nil), raw...)
	delay := time.Duration(mrand.Int63n(int64(m.maxDelay) + 1))
	time.AfterFunc(delay, func() { m.peer.eng.onPacket(wire, raw) })
	return nil
}

func (m *jitterCarrier) stop() {}

func newFullEcho(t *testing.T) (string, int) {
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
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	return "127.0.0.1", ln.Addr().(*net.TCPAddr).Port
}

func runWindowTransfer(t *testing.T, size int, maxDelay time.Duration, dropEvery int64) {
	t.Helper()
	host, port := newFullEcho(t)
	server := newEngine(func() acceptSnap {
		return acceptSnap{enabled: true, spoof: net.ParseIP("192.0.2.20"), key: "secret12"}
	}, coreICMP)
	client := newEngine(func() acceptSnap { return acceptSnap{} }, coreICMP)
	t.Cleanup(server.stop)
	t.Cleanup(client.stop)
	client.localIPFn = func(net.IP) (net.IP, error) { return net.ParseIP("198.51.100.8").To4(), nil }
	left := &jitterCarrier{maxDelay: maxDelay, dropEvery: dropEvery}
	right := &jitterCarrier{maxDelay: maxDelay, dropEvery: dropEvery}
	left.peer, right.peer = right, left
	left.eng, right.eng = server, client
	server.carrier, client.carrier = left, right

	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() {
		conn, err := client.dial(net.ParseIP("192.0.2.10"), net.ParseIP("203.0.113.10"), "secret12", host, port)
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		go func() {
			_, _ = conn.Write(payload)
		}()
		got := make([]byte, size)
		if _, err := io.ReadFull(conn, got); err != nil {
			result <- err
			return
		}
		if !bytes.Equal(got, payload) {
			result <- errors.New("payload mismatch")
			return
		}
		result <- nil
	}()

	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("transfer timed out")
	}
}

// TestTunnelWindowReorder pushes a large payload through a carrier that
// reorders frames, verifying the reorder buffer and cumulative ACK deliver a
// byte-exact stream across many chunks.
func TestTunnelWindowReorder(t *testing.T) {
	runWindowTransfer(t, 512*1024, 2*time.Millisecond, 0)
}

// TestTunnelWindowLossy adds packet loss on top of reordering, so the data only
// arrives intact if retransmission recovers the dropped frames.
func TestTunnelWindowLossy(t *testing.T) {
	runWindowTransfer(t, 128*1024, time.Millisecond, 19)
}
