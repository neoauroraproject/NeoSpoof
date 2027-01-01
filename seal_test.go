package main

import (
	"bytes"
	"testing"
)

func TestSealRoundTrip(t *testing.T) {
	a := newTconn(newEngine(func() acceptSnap { return acceptSnap{} }, coreICMP), 0x11223344, nil, nil, "secret12", true)
	b := newTconn(newEngine(func() acceptSnap { return acceptSnap{} }, coreICMP), 0x11223344, nil, nil, "secret12", false)
	defer a.shutdown(false)
	defer b.shutdown(false)

	msg := []byte("traffic that must stay confidential over the spoofed link")
	sealed := a.sealData(7, msg)
	if bytes.Contains(sealed, msg) {
		t.Fatal("plaintext is visible on the wire")
	}
	got, ok := b.openData(7, sealed)
	if !ok || !bytes.Equal(got, msg) {
		t.Fatalf("round trip failed: ok=%v got=%q", ok, got)
	}
}

func TestSealRejectsTamperAndWrongKey(t *testing.T) {
	a := newTconn(newEngine(func() acceptSnap { return acceptSnap{} }, coreICMP), 1, nil, nil, "secret12", true)
	good := newTconn(newEngine(func() acceptSnap { return acceptSnap{} }, coreICMP), 1, nil, nil, "secret12", false)
	wrong := newTconn(newEngine(func() acceptSnap { return acceptSnap{} }, coreICMP), 1, nil, nil, "otherkey9", false)
	defer a.shutdown(false)
	defer good.shutdown(false)
	defer wrong.shutdown(false)

	sealed := a.sealData(3, []byte("hello world"))
	if _, ok := wrong.openData(3, sealed); ok {
		t.Fatal("wrong key accepted ciphertext")
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0x01
	if _, ok := good.openData(3, tampered); ok {
		t.Fatal("tampered ciphertext accepted")
	}
	if _, ok := good.openData(4, sealed); ok {
		t.Fatal("wrong sequence (nonce) accepted")
	}
}
