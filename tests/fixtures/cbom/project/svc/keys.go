// Package svc holds Go key generation the CBOM inventory reads (fixture, never built).
package svc

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

func Keys(msg []byte) error {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agree, _ := ecdh.X25519().GenerateKey(rand.Reader)
	_ = ecdh.P384()
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	dk, _ := mlkem.GenerateKey768()
	digest := sha256.Sum256(msg)
	_, _ = rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, digest[:], nil)
	_, _ = ecdsa.SignASN1(rand.Reader, ecKey, digest[:])
	_ = ed25519.Sign(edKey, msg)
	// _, _ = rsa.GenerateKey(rand.Reader, 1024) is commented out and not read
	_, _ = agree, dk
	return nil
}
