/* TLS configuration: version bounds, cipher lists, TLS 1.3 suites, groups. */
#include <openssl/ssl.h>

SSL_CTX *client(void) {
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(c, TLS1_3_VERSION);
    SSL_CTX_set_cipher_list(c, "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256");
    SSL_CTX_set_ciphersuites(c, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
    SSL_CTX_set1_groups_list(c, "X25519:P-256");
    return c;
}

SSL_CTX *server(void) {
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_cipher_list(c, "HIGH:!aNULL:!MD5");
    return c;
}

int main(void) { return (client() != NULL) + (server() != NULL); }
