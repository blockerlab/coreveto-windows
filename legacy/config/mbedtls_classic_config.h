/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * User config overlay for mbedTLS 3.6.x (TLS 1.2 + TLS 1.3, XP SP3 compatible).
 * CRITICAL: Disables Windows BCryptGenRandom platform entropy so bcrypt.dll is
 * never imported; entropy is supplied by mbedtls_hardware_poll() via CryptGenRandom.
 */
#ifndef COREVETO_MBEDTLS_CLASSIC_CONFIG_H
#define COREVETO_MBEDTLS_CLASSIC_CONFIG_H

/* Ensure zero dependency on bcrypt.dll / Vista+ CNG APIs. */
#ifndef MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_NO_PLATFORM_ENTROPY
#endif
#ifndef MBEDTLS_ENTROPY_HARDWARE_ALT
#define MBEDTLS_ENTROPY_HARDWARE_ALT
#endif

/* Keep threading disabled inside mbedTLS (no libwinpthread); CoreVeto owns locks. */
#ifdef MBEDTLS_THREADING_PTHREAD
#undef MBEDTLS_THREADING_PTHREAD
#endif
#ifdef MBEDTLS_THREADING_C
#undef MBEDTLS_THREADING_C
#endif

/* Enable modern TLS 1.2 & 1.3 + Base64 + SHA-256/512 + SNI. */
#ifndef MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_PROTO_TLS1_2
#endif
#ifndef MBEDTLS_SSL_PROTO_TLS1_3
#define MBEDTLS_SSL_PROTO_TLS1_3
#endif
#ifndef MBEDTLS_SSL_SERVER_NAME_INDICATION
#define MBEDTLS_SSL_SERVER_NAME_INDICATION
#endif
#ifndef MBEDTLS_BASE64_C
#define MBEDTLS_BASE64_C
#endif
#ifndef MBEDTLS_SHA256_C
#define MBEDTLS_SHA256_C
#endif
#ifndef MBEDTLS_SHA512_C
#define MBEDTLS_SHA512_C
#endif
#ifndef MBEDTLS_CHACHA20_C
#define MBEDTLS_CHACHA20_C
#endif
#ifndef MBEDTLS_POLY1305_C
#define MBEDTLS_POLY1305_C
#endif
#ifndef MBEDTLS_CHACHAPOLY_C
#define MBEDTLS_CHACHAPOLY_C
#endif

#endif /* COREVETO_MBEDTLS_CLASSIC_CONFIG_H */
