//go:build !go1.13
// +build !go1.13

// The pre-Go-1.13 stand-in for ed25519_use.go: no Ed25519 in this build, which
// build.sh records so the ground truth does not expect it.
package main

func ed25519Signature(msg []byte) []byte { return make([]byte, 64) }
