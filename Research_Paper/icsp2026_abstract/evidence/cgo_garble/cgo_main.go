// Go program that calls OpenSSL through cgo, and Go's own crypto beside it.
package main

/*
#cgo LDFLAGS: -lcrypto
#include <openssl/evp.h>
#include <openssl/rsa.h>

static int seal(unsigned char *key, unsigned char *iv, unsigned char *in, int n, unsigned char *out) {
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int len = 0, total = 0;
	EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
	EVP_EncryptUpdate(ctx, out, &len, in, n);
	total = len;
	EVP_EncryptFinal_ex(ctx, out + len, &len);
	EVP_CIPHER_CTX_free(ctx);
	return total + len;
}

static int keygen(void) {
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
	EVP_PKEY *pkey = NULL;
	EVP_PKEY_keygen_init(ctx);
	EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072);
	int ok = EVP_PKEY_keygen(ctx, &pkey);
	EVP_PKEY_free(pkey);
	EVP_PKEY_CTX_free(ctx);
	return ok;
}
*/
import "C"

import (
	"crypto/sha256"
	"fmt"
	"unsafe"
)

func main() {
	key := make([]byte, 32)
	iv := make([]byte, 12)
	in := []byte("hello")
	out := make([]byte, 64)
	n := C.seal((*C.uchar)(unsafe.Pointer(&key[0])), (*C.uchar)(unsafe.Pointer(&iv[0])),
		(*C.uchar)(unsafe.Pointer(&in[0])), C.int(len(in)), (*C.uchar)(unsafe.Pointer(&out[0])))
	fmt.Println(n, C.keygen(), sha256.Sum256(out))
}
