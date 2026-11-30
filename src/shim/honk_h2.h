/* honk_h2.h -- opt-in RFC 9113 HTTP/2 + RFC 7541 HPACK codec for Honk `tls/`.
 *
 * Linked ONLY by `tls/honk_tls.build` (0 bytes in plain-HTTP binaries).
 * Translates multiplexed HTTP/2 streams transparently into pipelined HTTP/1.1
 * turns for Honk's worker loop and frames responses back into HTTP/2 HEADERS +
 * DATA frames with full flow control (WINDOW_UPDATE) and HPACK/Huffman support.
 */

#ifndef HONK_H2_H
#define HONK_H2_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct honk_h2_conn honk_h2_conn_t;

/* Raw TLS transport callbacks provided by honk_tls_shim.c.
 * Return >0 bytes, 0 on clean EOF, -1 with errno=EAGAIN on WANT_READ/WANT_WRITE,
 * or -1 with errno!=EAGAIN on fatal error. */
typedef ssize_t (*honk_h2_raw_read_fn)(void *ssl, int fd, void *buf, size_t len);
typedef ssize_t (*honk_h2_raw_write_fn)(void *ssl, int fd, const void *buf, size_t len);

honk_h2_conn_t *honk_h2_new(void *ssl, int fd,
                            honk_h2_raw_read_fn raw_read,
                            honk_h2_raw_write_fn raw_write);
void honk_h2_free(honk_h2_conn_t *h2);

/* Feed initial decrypted bytes already read during ALPN detection. Returns 0 or -1. */
int honk_h2_feed(honk_h2_conn_t *h2, const uint8_t *data, size_t len);

/* Transport hooks called by honk_tls_shim.c when ALPN negotiated "h2". */
ssize_t honk_h2_on_recv(honk_h2_conn_t *h2, void *out_buf, size_t out_len);
ssize_t honk_h2_on_send(honk_h2_conn_t *h2, const void *data, size_t len);

#endif /* HONK_H2_H */
