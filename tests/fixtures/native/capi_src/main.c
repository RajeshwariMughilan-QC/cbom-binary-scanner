/* Legacy CryptoAPI (advapi32.dll): ALG_IDs, key size in the flags' upper 16 bits, key and
   hash parameters set through pointers. */
#include <windows.h>
#include <wincrypt.h>

BOOL keys(HCRYPTPROV p) {
    HCRYPTKEY rsa = 0, aes = 0;
    DWORD mode = CRYPT_MODE_CBC;
    BOOL ok = CryptGenKey(p, CALG_RSA_KEYX, (2048 << 16) | CRYPT_EXPORTABLE, &rsa);
    ok &= CryptGenKey(p, CALG_AES_256, CRYPT_EXPORTABLE, &aes);
    ok &= CryptSetKeyParam(aes, KP_MODE, (BYTE *)&mode, 0);
    CryptDestroyKey(rsa);
    CryptDestroyKey(aes);
    return ok;
}

BOOL derive(HCRYPTPROV p) {
    HCRYPTHASH h = 0;
    HCRYPTKEY k = 0;
    BOOL ok = CryptCreateHash(p, CALG_SHA_256, 0, 0, &h);
    ok &= CryptDeriveKey(p, CALG_AES_128, h, 128 << 16, &k);
    CryptDestroyKey(k);
    CryptDestroyHash(h);
    return ok;
}

BOOL hmac(HCRYPTPROV p, HCRYPTKEY key) {
    HCRYPTHASH h = 0;
    HMAC_INFO info;
    ZeroMemory(&info, sizeof(info));
    info.HashAlgid = CALG_SHA1;
    BOOL ok = CryptCreateHash(p, CALG_HMAC, key, 0, &h);
    ok &= CryptSetHashParam(h, HP_HMAC_INFO, (BYTE *)&info, 0);
    CryptDestroyHash(h);
    return ok;
}

int main(void) {
    HCRYPTPROV p = 0;
    BOOL ok = CryptAcquireContextW(&p, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES,
                                   CRYPT_VERIFYCONTEXT);
    ok &= keys(p) & derive(p) & hmac(p, 0);
    CryptReleaseContext(p, 0);
    return !ok;
}
