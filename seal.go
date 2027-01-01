package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
)

// deriveAEAD turns the shared tunnel key (the same secret both ends already
// configure) into an AES-256-GCM AEAD. This gives tunnel payloads confidential
// ity and integrity — the "WireGuard-like" layer — without breaking spoofing,
// since only the inner payload is sealed while the crafted outer IP header stays
// ours. AES-GCM is in the standard library, so the binary keeps zero
// dependencies. The key is never sent: both ends derive the same AEAD offline.
func deriveAEAD(key string) (cipher.AEAD, error) {
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// dataNonce builds the 12-byte GCM nonce for one data frame. Uniqueness per key
// is guaranteed by the direction tag (initiator vs responder never collide),
// the per-connection random id, and the per-connection sequence number. A
// retransmission reuses the same (id, seq) on byte-identical plaintext, which is
// safe; distinct plaintext never shares a nonce.
func dataNonce(dst []byte, initiatorSend bool, id, seq uint32) {
	if initiatorSend {
		dst[0] = 1
	} else {
		dst[0] = 2
	}
	binary.BigEndian.PutUint32(dst[1:5], id)
	binary.BigEndian.PutUint32(dst[5:9], seq)
	dst[9], dst[10], dst[11] = 0, 0, 0
}
