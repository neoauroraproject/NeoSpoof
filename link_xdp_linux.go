//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
)

// xdpCarrier is the high-bandwidth spoofing core (phase 1). It crafts and sends
// exactly the same spoofed IP packets as the classic ICMP carrier, so source-IP
// spoofing is preserved, but it removes the two userspace bottlenecks of the
// classic path:
//
//   - send: several independent IPPROTO_RAW sockets with large SO_SNDBUF, picked
//     round-robin with no shared mutex, so many goroutines transmit in parallel;
//   - receive: one socket with a large SO_RCVBUF feeding a pool of decode
//     workers, so frame parsing scales across cores.
//
// Phase 2 (true AF_XDP zero-copy with an eBPF redirect program) plugs in behind
// this same carrier interface; it needs a C/eBPF build pipeline, a recent kernel
// and an XDP-capable NIC, so it is out of scope for a pure `go build`.
//
// NOTE: this path requires Linux + root and a real network interface; it cannot
// be exercised by the in-process memCarrier tests and must be verified on real
// hardware before production use.
type xdpCarrier struct {
	sendFDs []int
	recvFD  int
	rr      atomic.Uint32
	jobs    chan []byte
	once    sync.Once
}

const (
	xdpSendBuf = 4 << 20
	xdpRecvBuf = 8 << 20
	xdpQueue   = 2048
)

func startXDPCarrier(ctx context.Context, on func(net.IP, []byte)) (carrier, error) {
	workers := runtime.GOMAXPROCS(0)
	if workers > 8 {
		workers = 8
	}
	if workers < 1 {
		workers = 1
	}
	c := &xdpCarrier{jobs: make(chan []byte, xdpQueue)}

	for i := 0; i < workers; i++ {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
		if err != nil {
			c.closeFDs()
			return nil, errors.New("ساخت سوکت ارسال هسته‌ی پرسرعت ناموفق بود")
		}
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
			_ = syscall.Close(fd)
			c.closeFDs()
			return nil, errors.New("تنظیم IP_HDRINCL هسته‌ی پرسرعت ناموفق بود")
		}
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, xdpSendBuf)
		c.sendFDs = append(c.sendFDs, fd)
	}

	recvFD, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err != nil {
		c.closeFDs()
		return nil, errors.New("ساخت سوکت دریافت هسته‌ی پرسرعت ناموفق بود")
	}
	_ = syscall.SetsockoptInt(recvFD, syscall.SOL_SOCKET, syscall.SO_RCVBUF, xdpRecvBuf)
	tv := syscall.Timeval{Usec: 200000}
	_ = syscall.SetsockoptTimeval(recvFD, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	c.recvFD = recvFD

	for i := 0; i < workers; i++ {
		go c.worker(ctx, on)
	}
	go c.recvLoop(ctx)
	go func() {
		<-ctx.Done()
		c.stop()
	}()
	return c, nil
}

func (c *xdpCarrier) worker(ctx context.Context, on func(net.IP, []byte)) {
	for {
		select {
		case <-ctx.Done():
			return
		case raw := <-c.jobs:
			wire, frame, ok := parseFrame(raw)
			if !ok {
				continue
			}
			if _, _, _, _, good := decodeFrame(frame); !good {
				continue
			}
			on(wire, append([]byte(nil), frame...))
		}
	}
}

func (c *xdpCarrier) recvLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		buf := make([]byte, 2048)
		n, _, err := syscall.Recvfrom(c.recvFD, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ETIMEDOUT) {
				continue
			}
			return
		}
		select {
		case c.jobs <- buf[:n]:
		case <-ctx.Done():
			return
		default:
			// queue full: drop, the window layer retransmits
		}
	}
}

func (c *xdpCarrier) send(pkt []byte, dst net.IP) error {
	dst = dst.To4()
	if dst == nil {
		return errInput("مقصد تونل نامعتبر است")
	}
	var addr [4]byte
	copy(addr[:], dst)
	idx := int(c.rr.Add(1)-1) % len(c.sendFDs)
	if err := syscall.Sendto(c.sendFDs[idx], pkt, 0, &syscall.SockaddrInet4{Addr: addr}); err != nil {
		return errors.New("ارسال هسته‌ی پرسرعت ناموفق بود")
	}
	return nil
}

func (c *xdpCarrier) stop() {
	c.once.Do(func() {
		c.closeFDs()
		if c.recvFD != 0 {
			_ = syscall.Close(c.recvFD)
		}
	})
}

func (c *xdpCarrier) closeFDs() {
	for _, fd := range c.sendFDs {
		_ = syscall.Close(fd)
	}
	c.sendFDs = nil
}
