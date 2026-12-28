/*
 * A secure connection that uses little memory while it's quiet.
 *
 * mbedTLS keeps two buffers of about 16.7 KB for as long as a connection is
 * open: one for the largest message that could ever arrive, one for the largest
 * it could send. On a controller with a long string of lights that is what's
 * missing for the lights themselves. This gives each message a buffer of its
 * own size instead, and gives it back right after. It also drops the
 * certificates once they have been checked.
 *
 * Espressif's toolkit can do this too (CONFIG_MBEDTLS_DYNAMIC_BUFFER), but
 * the ready-built one that WLED uses has it switched off. The linker puts these
 * functions in front of mbedTLS's own: see "--wrap" in platformio_override.ini.
 *
 * What differs from Espressif's version: the receive buffer is sized as each
 * message's header arrives, so a long message right behind a short one can't
 * run over its end, and half a header isn't lost.
 *
 * For mbedTLS 2.28 as a TLS client only, which is all this firmware does.
 * startHandshake() is mbedTLS's own ssl_handshake_init(), which it doesn't
 * share (Apache License 2.0, Copyright The Mbed TLS Contributors).
 */

#include <string.h>
#include <mbedtls/platform.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_internal.h>
#include <mbedtls/version.h>

#if MBEDTLS_VERSION_NUMBER < 0x021C0000 || MBEDTLS_VERSION_NUMBER >= 0x03000000
  #error "small_tls.c relies on the insides of mbedTLS 2.28. Check it against this version."
#endif
#if defined(MBEDTLS_SSL_VARIABLE_BUFFER_LENGTH) || defined(MBEDTLS_SSL_DTLS_CONNECTION_ID) || defined(CONFIG_MBEDTLS_DYNAMIC_BUFFER)
  #error "small_tls.c doesn't go with this toolkit's settings."
#endif

int  __real_mbedtls_ssl_setup(mbedtls_ssl_context *ssl, const mbedtls_ssl_config *conf);
void __real_mbedtls_ssl_set_bio(mbedtls_ssl_context *ssl, void *bio, mbedtls_ssl_send_t *send, mbedtls_ssl_recv_t *recv, mbedtls_ssl_recv_timeout_t *recvTimeout);
int  __real_mbedtls_ssl_handshake_client_step(mbedtls_ssl_context *ssl);
int  __real_mbedtls_ssl_read(mbedtls_ssl_context *ssl, unsigned char *buf, size_t len);
int  __real_mbedtls_ssl_write(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len);
void __real_mbedtls_ssl_free(mbedtls_ssl_context *ssl);
int  __real_mbedtls_ssl_session_reset(mbedtls_ssl_context *ssl);

/* Every buffer starts with an 8-byte counter, then the 5-byte header of a message. */
#define COUNTER 8
#define HEADER  5
/* While nothing goes on: enough for that, and for an alert, which mbedTLS sends without asking (at most 95 bytes). */
#define IDLE    128
/* What encryption adds: 16 for the start value, up to 48 for the seal, up to 16 to fill up. */
#define SEAL    96
/* The longest piece to send at once. Longer ones go out in several. */
#define MAX_OUT 2048
/* Our longest message while connecting, other than our certificate. */
#define HANDSHAKE_OUT 2048

typedef struct {
  mbedtls_ssl_context *ssl;
  void *bio;
  mbedtls_ssl_send_t *send;
  mbedtls_ssl_recv_t *recv;
  size_t inSize, outSize;           /* of the buffers in use now */
  unsigned char in[IDLE], out[IDLE];
} Small;

/* A connection set up below has buffers, and its pointer for reading and writing leads here. */
static Small *smallOf(const mbedtls_ssl_context *ssl) { return ssl->in_buf ? (Small*)ssl->p_bio : NULL; }

static void release(unsigned char *buffer, size_t size, const unsigned char *idle) {
  if (!buffer || buffer == idle) return;
  mbedtls_platform_zeroize(buffer, size);
  mbedtls_free(buffer);
}

static void useIn(Small *s, unsigned char *buffer, size_t size) {
  mbedtls_ssl_context *ssl = s->ssl;
  /* The counter and what has come in of the header move along. */
  if (ssl->in_buf && ssl->in_buf != buffer) memcpy(buffer, ssl->in_buf, COUNTER + HEADER);
  release(ssl->in_buf, s->inSize, s->in);
  s->inSize = size;
  ssl->in_buf = buffer;
  ssl->in_hdr = buffer + COUNTER;
  mbedtls_ssl_update_in_pointers(ssl);
}

static void useOut(Small *s, unsigned char *buffer, size_t size) {
  mbedtls_ssl_context *ssl = s->ssl;
  release(ssl->out_buf, s->outSize, s->out);
  s->outSize = size;
  ssl->out_buf = buffer;
  ssl->out_hdr = buffer + COUNTER;
  mbedtls_ssl_update_out_pointers(ssl, ssl->transform_out);
}

/* ---- receiving ---- */

/* Between messages nothing in the buffer is needed any more. */
static void settleIn(Small *s) {
  mbedtls_ssl_context *ssl = s->ssl;
  if (ssl->in_buf == s->in || ssl->in_left || ssl->in_offt || ssl->keep_current_message) return;
  if (ssl->in_hslen && ssl->in_hslen < ssl->in_msglen) return; /* another handshake message in the same record */
  ssl->in_msglen = 0;
  ssl->in_hslen = 0;
  useIn(s, s->in, IDLE);
}

/* mbedTLS asks for a header first, then for the rest. In between is the moment to make room for it. */
static int onReceive(void *context, unsigned char *buf, size_t len) {
  Small *s = (Small*)context;
  mbedtls_ssl_context *ssl = s->ssl;
  /* Must never happen; better to lose the connection than to write past the end. */
  if (buf < ssl->in_buf || buf + len > ssl->in_buf + s->inSize) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
  const int got = s->recv(s->bio, buf, len);
  if (got <= 0 || ssl->in_left >= HEADER || ssl->in_left + got < HEADER) return got;

  const size_t body = ((size_t)ssl->in_hdr[3] << 8) | ssl->in_hdr[4];
  if (body > MBEDTLS_SSL_IN_PAYLOAD_LEN) return MBEDTLS_ERR_SSL_INVALID_RECORD;
  const size_t size = COUNTER + HEADER + body;
  if (size > s->inSize) {
    unsigned char *bigger = mbedtls_calloc(1, size);
    if (!bigger) return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    useIn(s, bigger, size);
  }
  return got;
}

static int onSend(void *context, const unsigned char *buf, size_t len) {
  Small *s = (Small*)context;
  return s->send(s->bio, buf, len);
}

/* ---- sending ---- */

static void settleOut(Small *s) {
  if (s->ssl->out_buf != s->out && !s->ssl->out_left) useOut(s, s->out, IDLE);
}

static int roomToSend(Small *s, size_t len) {
  mbedtls_ssl_context *ssl = s->ssl;
  const size_t size = COUNTER + HEADER + len + SEAL;
  if (size <= s->outSize) return 0;
  /* Something is still waiting to go out of the old one. */
  if (ssl->out_left) {
    const int err = mbedtls_ssl_flush_output(ssl);
    if (err) return err;
  }
  unsigned char *bigger = mbedtls_calloc(1, size);
  if (!bigger) return MBEDTLS_ERR_SSL_ALLOC_FAILED;
  useOut(s, bigger, size);
  return 0;
}

/* ---- in front of mbedTLS's own ---- */

static void updateChecksum(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len) {
#if defined(MBEDTLS_SSL_PROTO_SSL3) || defined(MBEDTLS_SSL_PROTO_TLS1) || defined(MBEDTLS_SSL_PROTO_TLS1_1)
  mbedtls_md5_update_ret(&ssl->handshake->fin_md5, buf, len);
  mbedtls_sha1_update_ret(&ssl->handshake->fin_sha1, buf, len);
#endif
#if defined(MBEDTLS_SSL_PROTO_TLS1_2)
#if defined(MBEDTLS_SHA256_C)
  mbedtls_sha256_update_ret(&ssl->handshake->fin_sha256, buf, len);
#endif
#if defined(MBEDTLS_SHA512_C)
  mbedtls_sha512_update_ret(&ssl->handshake->fin_sha512, buf, len);
#endif
#endif
}

static int startHandshake(mbedtls_ssl_context *ssl) {
  ssl->transform_negotiate = mbedtls_calloc(1, sizeof(mbedtls_ssl_transform));
  ssl->session_negotiate   = mbedtls_calloc(1, sizeof(mbedtls_ssl_session));
  ssl->handshake           = mbedtls_calloc(1, sizeof(mbedtls_ssl_handshake_params));
  if (!ssl->transform_negotiate || !ssl->session_negotiate || !ssl->handshake) {
    mbedtls_free(ssl->transform_negotiate);
    mbedtls_free(ssl->session_negotiate);
    mbedtls_free(ssl->handshake);
    ssl->transform_negotiate = NULL;
    ssl->session_negotiate = NULL;
    ssl->handshake = NULL;
    return MBEDTLS_ERR_SSL_ALLOC_FAILED;
  }
  mbedtls_ssl_session_init(ssl->session_negotiate);
  mbedtls_ssl_transform_init(ssl->transform_negotiate);

  mbedtls_ssl_handshake_params *h = ssl->handshake;
#if defined(MBEDTLS_SSL_PROTO_SSL3) || defined(MBEDTLS_SSL_PROTO_TLS1) || defined(MBEDTLS_SSL_PROTO_TLS1_1)
  mbedtls_md5_init(&h->fin_md5);
  mbedtls_sha1_init(&h->fin_sha1);
  mbedtls_md5_starts_ret(&h->fin_md5);
  mbedtls_sha1_starts_ret(&h->fin_sha1);
#endif
#if defined(MBEDTLS_SSL_PROTO_TLS1_2)
#if defined(MBEDTLS_SHA256_C)
  mbedtls_sha256_init(&h->fin_sha256);
  mbedtls_sha256_starts_ret(&h->fin_sha256, 0);
#endif
#if defined(MBEDTLS_SHA512_C)
  mbedtls_sha512_init(&h->fin_sha512);
  mbedtls_sha512_starts_ret(&h->fin_sha512, 1);
#endif
#endif
  h->update_checksum = updateChecksum;
#if defined(MBEDTLS_SSL_PROTO_TLS1_2) && defined(MBEDTLS_KEY_EXCHANGE_WITH_CERT_ENABLED)
  mbedtls_ssl_sig_hash_set_init(&h->hash_algs);
#endif
#if defined(MBEDTLS_DHM_C)
  mbedtls_dhm_init(&h->dhm_ctx);
#endif
#if defined(MBEDTLS_ECDH_C)
  mbedtls_ecdh_init(&h->ecdh_ctx);
#endif
#if defined(MBEDTLS_KEY_EXCHANGE_ECJPAKE_ENABLED)
  mbedtls_ecjpake_init(&h->ecjpake_ctx);
#endif
#if defined(MBEDTLS_SSL_ECP_RESTARTABLE_ENABLED)
  mbedtls_x509_crt_restart_init(&h->ecrs_ctx);
#endif
#if defined(MBEDTLS_SSL_SERVER_NAME_INDICATION)
  h->sni_authmode = MBEDTLS_SSL_VERIFY_UNSET;
#endif
#if defined(MBEDTLS_X509_CRT_PARSE_C) && !defined(MBEDTLS_SSL_KEEP_PEER_CERTIFICATE)
  mbedtls_pk_init(&h->peer_pubkey);
#endif
  return 0;
}

int __wrap_mbedtls_ssl_setup(mbedtls_ssl_context *ssl, const mbedtls_ssl_config *conf) {
  if (conf->endpoint != MBEDTLS_SSL_IS_CLIENT || conf->transport != MBEDTLS_SSL_TRANSPORT_STREAM) return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
  Small *s = mbedtls_calloc(1, sizeof(Small));
  if (!s) return MBEDTLS_ERR_SSL_ALLOC_FAILED;
  const int err = startHandshake(ssl);
  if (err) {
    mbedtls_free(s);
    return err;
  }
  ssl->conf = conf;
#if defined(MBEDTLS_SSL_RENEGOTIATION)
  /* Espressif allows the server to negotiate anew later on. Without the certificates that can't work, so refuse it. */
  mbedtls_ssl_conf_renegotiation((mbedtls_ssl_config*)conf, MBEDTLS_SSL_RENEGOTIATION_DISABLED);
#endif
  s->ssl = ssl;
  s->inSize = s->outSize = IDLE;
  ssl->in_buf  = s->in;
  ssl->out_buf = s->out;
  mbedtls_ssl_reset_in_out_pointers(ssl);
  /* In case the way to read and write was set before this. */
  s->bio  = ssl->p_bio;
  s->send = ssl->f_send;
  s->recv = ssl->f_recv;
  __real_mbedtls_ssl_set_bio(ssl, s, onSend, onReceive, NULL);
  return 0;
}

void __wrap_mbedtls_ssl_set_bio(mbedtls_ssl_context *ssl, void *bio, mbedtls_ssl_send_t *send, mbedtls_ssl_recv_t *recv, mbedtls_ssl_recv_timeout_t *recvTimeout) {
  Small *s = smallOf(ssl);
  if (!s) {
    __real_mbedtls_ssl_set_bio(ssl, bio, send, recv, recvTimeout);
    return;
  }
  /* Nothing in this firmware reads with a time limit of its own. */
  s->bio  = bio;
  s->send = send;
  s->recv = recv;
}

/* They have done their work, and take several KB. A new connection reads them again. */
static void dropCertificates(mbedtls_ssl_context *ssl) {
#if defined(MBEDTLS_SSL_KEEP_PEER_CERTIFICATE)
  if (ssl->session && ssl->session->peer_cert) {
    mbedtls_x509_crt_free(ssl->session->peer_cert);
    mbedtls_free(ssl->session->peer_cert);
    ssl->session->peer_cert = NULL;
  }
#endif
  /* Their owner frees these again later, which is fine: what's left of each is empty. */
  mbedtls_ssl_config *conf = (mbedtls_ssl_config*)ssl->conf;
  if (conf->ca_chain) mbedtls_x509_crt_free(conf->ca_chain);
  conf->ca_chain = NULL;
  while (conf->key_cert) {
    mbedtls_ssl_key_cert *next = conf->key_cert->next;
    if (conf->key_cert->cert) mbedtls_x509_crt_free(conf->key_cert->cert);
    if (conf->key_cert->key) mbedtls_pk_free(conf->key_cert->key);
    mbedtls_free(conf->key_cert);
    conf->key_cert = next;
  }
}

int __wrap_mbedtls_ssl_handshake_client_step(mbedtls_ssl_context *ssl) {
  Small *s = smallOf(ssl);
  if (!s) return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
  size_t len = 0;
  switch (ssl->state) {
    case MBEDTLS_SSL_CLIENT_CERTIFICATE:
      for (const mbedtls_ssl_key_cert *k = ssl->conf->key_cert; k; k = k->next) {
        for (const mbedtls_x509_crt *c = k->cert; c; c = c->next) len += 3 + c->raw.len;
      }
      len += HANDSHAKE_OUT;
      break;
    case MBEDTLS_SSL_CLIENT_HELLO:
    case MBEDTLS_SSL_CLIENT_KEY_EXCHANGE:
    case MBEDTLS_SSL_CERTIFICATE_VERIFY:
    case MBEDTLS_SSL_CLIENT_CHANGE_CIPHER_SPEC:
    case MBEDTLS_SSL_CLIENT_FINISHED:
      len = HANDSHAKE_OUT;
      break;
    default:
      break;
  }
  int err = len ? roomToSend(s, len) : 0;
  if (!err) err = __real_mbedtls_ssl_handshake_client_step(ssl);
  if (err) return err;
  settleOut(s);
  settleIn(s);
  if (ssl->state == MBEDTLS_SSL_HANDSHAKE_OVER) dropCertificates(ssl);
  return 0;
}

int __wrap_mbedtls_ssl_read(mbedtls_ssl_context *ssl, unsigned char *buf, size_t len) {
  Small *s = smallOf(ssl);
  if (!s) return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
  const int ret = __real_mbedtls_ssl_read(ssl, buf, len);
  settleIn(s);
  return ret;
}

/* May send less than asked, like the original; the caller then comes back with the rest. */
int __wrap_mbedtls_ssl_write(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len) {
  Small *s = smallOf(ssl);
  if (!s) return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
  if (len > MAX_OUT) len = MAX_OUT;
  if (!ssl->out_left) {
    const int err = roomToSend(s, len);
    if (err) return err;
  }
  const int ret = __real_mbedtls_ssl_write(ssl, buf, len);
  settleOut(s);
  return ret;
}

void __wrap_mbedtls_ssl_free(mbedtls_ssl_context *ssl) {
  Small *s = ssl ? smallOf(ssl) : NULL;
  if (s) {
    release(ssl->in_buf, s->inSize, s->in);
    release(ssl->out_buf, s->outSize, s->out);
    ssl->in_buf = ssl->out_buf = NULL;
  }
  __real_mbedtls_ssl_free(ssl);
  if (s) {
    mbedtls_platform_zeroize(s, sizeof(*s));
    mbedtls_free(s);
  }
}

/* It would clear 16 KB that aren't there. Nothing here starts over on the same connection. */
int __wrap_mbedtls_ssl_session_reset(mbedtls_ssl_context *ssl) {
  (void)ssl;
  return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
}

/*
 * These names exist only with all of the "--wrap" settings. The add-on calls this
 * so that a build that misses one fails, instead of crashing or using 33 KB more.
 */
int houseLightsSmallTls(void) {
  static void *const volatile needed[] = {
    (void*)__real_mbedtls_ssl_setup, (void*)__real_mbedtls_ssl_set_bio, (void*)__real_mbedtls_ssl_handshake_client_step,
    (void*)__real_mbedtls_ssl_read, (void*)__real_mbedtls_ssl_write, (void*)__real_mbedtls_ssl_free,
    (void*)__real_mbedtls_ssl_session_reset,
  };
  int all = 1;
  for (size_t i = 0; i < sizeof(needed) / sizeof(*needed); i++) all &= needed[i] != NULL;
  return all;
}
