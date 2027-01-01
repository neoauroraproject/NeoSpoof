//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
)

func spoofReady() error {
	if os.Geteuid() != 0 {
		return errors.New("سوکت خام به root نیاز دارد. پنل را با sudo اجرا کنید")
	}
	return nil
}

type linuxCarrier struct {
	sendFD int
	recvFD int
	once   sync.Once
	mu     sync.Mutex
}

func startCarrier(ctx context.Context, core string, on func(net.IP, []byte)) (carrier, error) {
	if err := spoofReady(); err != nil {
		return nil, err
	}
	if core == coreXDP {
		return startXDPCarrier(ctx, on)
	}
	return startICMPCarrier(ctx, on)
}

func startICMPCarrier(ctx context.Context, on func(net.IP, []byte)) (carrier, error) {
	sendFD, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return nil, errors.New("ساخت سوکت ارسال تونل ناموفق بود")
	}
	if err := syscall.SetsockoptInt(sendFD, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		_ = syscall.Close(sendFD)
		return nil, errors.New("تنظیم IP_HDRINCL ناموفق بود")
	}
	recvFD, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err != nil {
		_ = syscall.Close(sendFD)
		return nil, errors.New("ساخت سوکت دریافت تونل ناموفق بود")
	}
	tv := syscall.Timeval{Usec: 200000}
	_ = syscall.SetsockoptTimeval(recvFD, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	c := &linuxCarrier{sendFD: sendFD, recvFD: recvFD}
	go c.loop(ctx, on)
	go func() {
		<-ctx.Done()
		c.stop()
	}()
	return c, nil
}

func (c *linuxCarrier) loop(ctx context.Context, on func(net.IP, []byte)) {
	buf := make([]byte, 2048)
	for {
		if ctx.Err() != nil {
			return
		}
		n, _, err := syscall.Recvfrom(c.recvFD, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ETIMEDOUT) {
				continue
			}
			return
		}
		wire, raw, ok := parseFrame(buf[:n])
		if !ok {
			continue
		}
		if _, _, _, _, good := decodeFrame(raw); !good {
			continue
		}
		on(wire, append([]byte(nil), raw...))
	}
}

func (c *linuxCarrier) send(pkt []byte, dst net.IP) error {
	dst = dst.To4()
	if dst == nil {
		return errInput("مقصد تونل نامعتبر است")
	}
	var addr [4]byte
	copy(addr[:], dst)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := syscall.Sendto(c.sendFD, pkt, 0, &syscall.SockaddrInet4{Addr: addr}); err != nil {
		return errors.New("ارسال تونل ناموفق بود")
	}
	return nil
}

func (c *linuxCarrier) stop() {
	c.once.Do(func() {
		_ = syscall.Close(c.sendFD)
		_ = syscall.Close(c.recvFD)
	})
}
