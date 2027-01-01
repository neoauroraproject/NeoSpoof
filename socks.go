package main

import (
	"encoding/binary"
	"io"
	"net"
	"time"
)

func serveSocks(conn net.Conn, dial func(host string, port int) (net.Conn, error)) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	head := make([]byte, 258)
	if _, err := io.ReadFull(conn, head[:2]); err != nil || head[0] != 5 {
		return
	}
	nmethods := int(head[1])
	if nmethods == 0 || nmethods > 255 {
		return
	}
	if _, err := io.ReadFull(conn, head[:nmethods]); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	if _, err := io.ReadFull(conn, head[:4]); err != nil || head[0] != 5 {
		return
	}
	if head[1] != 1 {
		_, _ = conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	host, port, err := readSocksAddr(conn, head[3])
	if err != nil {
		_, _ = conn.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	remote, err := dial(host, port)
	if err != nil {
		_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	errc := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, conn)
		errc <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, remote)
		errc <- struct{}{}
	}()
	<-errc
}

func readSocksAddr(r io.Reader, atyp byte) (string, int, error) {
	switch atyp {
	case 1:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", 0, err
		}
		ip := net.IP(buf[:4]).String()
		return ip, int(binary.BigEndian.Uint16(buf[4:6])), nil
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", 0, err
		}
		buf := make([]byte, int(n[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		host := string(buf[:n[0]])
		if !validHost(host) {
			return "", 0, errInput("مقصد پروکسی نامعتبر است")
		}
		return host, int(binary.BigEndian.Uint16(buf[n[0]:])), nil
	default:
		return "", 0, errInput("این نوع آدرس پشتیبانی نمی‌شود")
	}
}
