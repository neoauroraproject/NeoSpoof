package main

import (
	"encoding/binary"
	"net"
)

const (
	tunnelMagic          = "NSF1"
	frameHead            = 16
	frameMaxPayload      = 1456
	frameChunk           = 1400
	frameOpen       byte = 1
	frameData       byte = 2
	frameClose      byte = 3
	frameOK         byte = 4
	frameFail       byte = 5
	frameAck        byte = 6
)

func encodeFrame(kind byte, id, seq uint32, payload []byte) ([]byte, error) {
	if len(payload) > frameMaxPayload {
		return nil, errInput("بسته تونل بزرگ است")
	}
	buf := make([]byte, frameHead+len(payload))
	copy(buf[:4], tunnelMagic)
	buf[4] = 1
	buf[5] = kind
	binary.BigEndian.PutUint32(buf[6:10], id)
	binary.BigEndian.PutUint32(buf[10:14], seq)
	binary.BigEndian.PutUint16(buf[14:16], uint16(len(payload)))
	copy(buf[frameHead:], payload)
	return buf, nil
}

func decodeFrame(b []byte) (kind byte, id, seq uint32, payload []byte, ok bool) {
	if len(b) < frameHead || string(b[:4]) != tunnelMagic || b[4] != 1 {
		return 0, 0, 0, nil, false
	}
	n := int(binary.BigEndian.Uint16(b[14:16]))
	if n > frameMaxPayload || len(b) < frameHead+n {
		return 0, 0, 0, nil, false
	}
	return b[5], binary.BigEndian.Uint32(b[6:10]), binary.BigEndian.Uint32(b[10:14]), append([]byte(nil), b[frameHead:frameHead+n]...), true
}

func encodeOpen(key string, real net.IP, port int, host string) ([]byte, error) {
	real = real.To4()
	if real == nil || !validKey(key) || !validHost(host) || port < 1 || port > 65535 {
		return nil, errInput("درخواست تونل نامعتبر است")
	}
	buf := make([]byte, 1+len(key)+4+2+len(host))
	buf[0] = byte(len(key))
	copy(buf[1:], key)
	copy(buf[1+len(key):], real)
	binary.BigEndian.PutUint16(buf[1+len(key)+4:], uint16(port))
	copy(buf[1+len(key)+6:], host)
	return buf, nil
}

func decodeOpen(b []byte) (key string, real net.IP, port int, host string, ok bool) {
	if len(b) < 1 {
		return "", nil, 0, "", false
	}
	klen := int(b[0])
	if klen < 8 || klen > 32 || len(b) < 1+klen+6 {
		return "", nil, 0, "", false
	}
	key = string(b[1 : 1+klen])
	real = net.IPv4(b[1+klen], b[2+klen], b[3+klen], b[4+klen]).To4()
	port = int(binary.BigEndian.Uint16(b[1+klen+4:]))
	host = string(b[1+klen+6:])
	if !validKey(key) || !validHost(host) || port < 1 {
		return "", nil, 0, "", false
	}
	return key, real, port, host, true
}

func validKey(s string) bool {
	if len(s) < 8 || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if r < 33 || r > 126 {
			return false
		}
	}
	return true
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if r <= 32 || r > 126 {
			return false
		}
	}
	return true
}
