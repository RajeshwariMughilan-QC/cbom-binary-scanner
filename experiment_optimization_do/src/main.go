// Optimisation experiment: one program, built many ways, scanned with cbom-scan.
// Ground truth is in ../ground_truth.json. Only Go 1.12 stdlib APIs are used here
// so every gccgo from GCC 9 (libgo = Go 1.12) builds it; Ed25519 (Go 1.13) is in
// ed25519_use.go behind a build constraint.
package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"os"
)

// sigma is the ChaCha20 "expand 32-byte k" constant, written out in user code so
// the optimiser decides whether it stays a table in .rodata/.data or is folded
// into instruction immediates.
var sigma = [4]uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}

func rotl(x uint32, n uint) uint32 { return x<<n | x>>(32-n) }

func quarterRound(a, b, c, d *uint32) {
	*a += *b
	*d = rotl(*d^*a, 16)
	*c += *d
	*b = rotl(*b^*c, 12)
	*a += *b
	*d = rotl(*d^*a, 8)
	*c += *d
	*b = rotl(*b^*c, 7)
}

// chacha20Block is a hand-written ChaCha20 block function (not crypto/*).
func chacha20Block(key [8]uint32, counter uint32, nonce [3]uint32) [64]byte {
	var s [16]uint32
	s[0], s[1], s[2], s[3] = sigma[0], sigma[1], sigma[2], sigma[3]
	copy(s[4:12], key[:])
	s[12] = counter
	copy(s[13:16], nonce[:])
	w := s
	for i := 0; i < 10; i++ {
		quarterRound(&w[0], &w[4], &w[8], &w[12])
		quarterRound(&w[1], &w[5], &w[9], &w[13])
		quarterRound(&w[2], &w[6], &w[10], &w[14])
		quarterRound(&w[3], &w[7], &w[11], &w[15])
		quarterRound(&w[0], &w[5], &w[10], &w[15])
		quarterRound(&w[1], &w[6], &w[11], &w[12])
		quarterRound(&w[2], &w[7], &w[8], &w[13])
		quarterRound(&w[3], &w[4], &w[9], &w[14])
	}
	var out [64]byte
	for i := range w {
		binary.LittleEndian.PutUint32(out[4*i:], w[i]+s[i])
	}
	return out
}

// unusedLegacyDES is never called. It is the only reference to crypto/des, so
// DES appears in the binary only if dead code survives the build.
func unusedLegacyDES(key []byte) []byte {
	b, _ := des.NewCipher(key)
	out := make([]byte, 8)
	b.Encrypt(out, make([]byte, 8))
	return out
}

func main() {
	msg := []byte("optimisation experiment")

	k := make([]byte, 32)
	_, _ = rand.Read(k)

	blk, _ := aes.NewCipher(k)
	gcm, _ := cipher.NewGCM(blk)
	ct := gcm.Seal(nil, make([]byte, 12), msg, nil)

	cbc := cipher.NewCBCEncrypter(blk, make([]byte, 16))
	buf := make([]byte, 32)
	cbc.CryptBlocks(buf, buf)

	r, _ := rc4.NewCipher(k[:16])
	r.XORKeyStream(buf, buf)

	m5 := md5.Sum(msg)
	s1 := sha1.Sum(msg)
	s256 := sha256.Sum256(msg)
	s512 := sha512.Sum512(msg)

	mac := hmac.New(sha256.New, k)
	mac.Write(msg)
	tag := mac.Sum(nil)

	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	sig, _ := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, s256[:])

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	er, es, _ := ecdsa.Sign(rand.Reader, ek, s256[:])

	edsig := ed25519Signature(msg) // ed25519_use.go, or empty before Go 1.13

	cfg := &tls.Config{MinVersion: tls.VersionTLS12}

	var key [8]uint32
	cc := chacha20Block(key, 1, [3]uint32{0, 0x4a, 0})

	_ = os.Args
	fmt.Println(len(ct), m5[0], s1[0], s512[0], len(tag), len(sig), er.BitLen() > 0, es.BitLen() > 0, len(edsig), cfg.MinVersion, cc[0])
}
