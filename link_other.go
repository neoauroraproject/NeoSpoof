//go:build !linux

package main

import (
	"context"
	"errors"
	"net"
)

func spoofReady() error {
	return errors.New("ارسال و دریافت اسپوف فقط روی لینوکس با sudo انجام می‌شود")
}

func startCarrier(ctx context.Context, core string, on func(net.IP, []byte)) (carrier, error) {
	_ = core
	return nil, spoofReady()
}
