package main

import (
	"crypto/sha256"
	"os"
)

func main() {
	sum := sha256.Sum256([]byte(os.Args[0]))
	os.Stdout.Write(sum[:])
}
