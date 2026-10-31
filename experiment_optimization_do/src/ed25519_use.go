//go:build go1.13
// +build go1.13

// crypto/ed25519 joined the standard library in Go 1.13. gccgo 9's libgo is
// Go 1.12, so its build takes ed25519_absent.go instead (build.sh picks the
// file for gccgo; gc applies these constraints itself).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
)

func ed25519Signature(msg []byte) []byte {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	return ed25519.Sign(key, msg)
}
