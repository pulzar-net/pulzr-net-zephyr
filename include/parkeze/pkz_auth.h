/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Who may use the device's own web UI (protocol section 6).
 *
 * A request through Parkeze Net carries X-Parkeze-Assertion, a short-lived
 * ES256 JWT naming the person's role. Any other request needs the device's
 * local password. Where a request came from decides nothing: behind a
 * gateway, remote requests arrive from the gateway's LAN address.
 */

#ifndef PARKEZE_PKZ_AUTH_H_
#define PARKEZE_PKZ_AUTH_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>
#include <parkeze/pkz_manifest.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * The claims of a verified assertion. Its role is viewer, operator, owner, or
 * admin (an org admin, PKZ_ROLE_ADMIN, above owner).
 */
struct pkz_assertion {
	enum pkz_role role;
	char sub[64];
	char name[64];
	int64_t exp;
};

/**
 * Verify an assertion with the key from enrollment, for this device's EUI,
 * at the current time.
 *
 * @retval 0 valid; @p out holds its claims
 * @retval -EACCES bad signature, issuer, audience or role
 * @retval -ETIMEDOUT expired
 * @retval -EAGAIN the clock is not set yet
 * @retval -ENOENT not enrolled
 * @retval -EINVAL malformed
 */
int pkz_assertion_verify(const char *token, size_t len, struct pkz_assertion *out);

/** The same with an explicit key, audience and time, for tests and tools. */
int pkz_assertion_verify_with(psa_key_id_t key, const char *aud, int64_t now,
			      const char *token, size_t len, struct pkz_assertion *out);

/** Import a PEM public key (SubjectPublicKeyInfo, P-256) as a volatile PSA key. */
int pkz_assertion_key_import(const char *pem, size_t len, psa_key_id_t *key);

/** Set the local password; it is kept only as a salted PBKDF2 hash. */
int pkz_local_password_set(const char *password);

/** Whether a local password is set. */
bool pkz_local_password_is_set(void);

/** Check a password against the local one, in constant time. */
bool pkz_local_password_check(const char *password, size_t len);

#if defined(CONFIG_PKZ_HTTP_AUTH) || defined(__DOXYGEN__)
struct http_request_ctx;

/**
 * Decide a request for an HTTP server handler: a valid X-Parkeze-Assertion
 * gives its role; otherwise Basic authorization with the local password
 * gives PKZ_ROLE_OWNER. Captures both headers itself.
 *
 * @p local says which it was: true for the local password, false for an
 * assertion, which always means a person reaching the device through Parkeze
 * Net. A UI refuses remote: false actions (a safety reset, say) unless local.
 *
 * A WebSocket upgrade carries one assertion, minted for the handshake: verify
 * it at the upgrade and keep the socket open past the assertion's exp.
 *
 * @retval 0 allowed as @p role
 * @retval -EACCES neither (answer 401 with WWW-Authenticate: Basic)
 */
int pkz_http_authorize(const struct http_request_ctx *req, enum pkz_role *role, bool *local);
#endif

#ifdef __cplusplus
}
#endif

#endif /* PARKEZE_PKZ_AUTH_H_ */
