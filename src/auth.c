/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/* X-Parkeze-Assertion and the local password (protocol section 6). */

#include <errno.h>
#include <string.h>
#include <strings.h>

#include <mbedtls/constant_time.h>
#include <zephyr/logging/log.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/base64.h>
#include <parkeze/pkz_auth.h>

#include "internal.h"

#ifdef CONFIG_PKZ_HTTP_AUTH
#include <zephyr/net/http/server.h>
#endif

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

#define JWT_MAX 1024
/* Clocks on either side may be a little apart. */
#define SKEW_S 30

/* JWTs use the URL-safe alphabet without padding; Zephyr's decoder wants the standard one. */
static int b64url_decode(const char *in, size_t len, uint8_t *out, size_t size, size_t *olen)
{
	uint8_t tmp[JWT_MAX];
	size_t n = 0;

	if (len + 3 > sizeof(tmp)) {
		return -EINVAL;
	}
	for (size_t i = 0; i < len; i++) {
		tmp[n++] = in[i] == '-' ? '+' : in[i] == '_' ? '/' : in[i];
	}
	while (n % 4 != 0) {
		tmp[n++] = '=';
	}
	return base64_decode(out, size, olen, tmp, n) == 0 ? 0 : -EINVAL;
}

static enum pkz_role role_of(const char *s)
{
	static const char *const names[] = {
		[PKZ_ROLE_VIEWER] = "viewer",
		[PKZ_ROLE_OPERATOR] = "operator",
		[PKZ_ROLE_OWNER] = "owner",
		[PKZ_ROLE_ADMIN] = "admin",
	};

	for (size_t i = PKZ_ROLE_VIEWER; i < ARRAY_SIZE(names); i++) {
		if (strcmp(s, names[i]) == 0) {
			return i;
		}
	}
	return PKZ_ROLE_NONE;
}

int pkz_assertion_verify_with(psa_key_id_t key, const char *aud, int64_t now,
			      const char *token, size_t len, struct pkz_assertion *out)
{
	char json[512];
	char s[24];
	uint8_t sig[72];
	struct pkz_val doc;
	double exp, iat;
	const char *dot1 = memchr(token, '.', len);
	const char *dot2 = dot1 != NULL ? memchr(dot1 + 1, '.', token + len - dot1 - 1) : NULL;
	size_t n;
	int ret;

	if (dot2 == NULL || len > JWT_MAX) {
		return -EINVAL;
	}

	/* The signature first: nothing in an unverified token is believed. */
	ret = b64url_decode(dot2 + 1, token + len - dot2 - 1, sig, sizeof(sig), &n);
	if (ret < 0 || n != 64) {
		return -EINVAL;
	}
	if (psa_verify_message(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), (const uint8_t *)token,
			       dot2 - token, sig, n) != PSA_SUCCESS) {
		return -EACCES;
	}

	ret = b64url_decode(token, dot1 - token, (uint8_t *)json, sizeof(json) - 1, &n);
	if (ret < 0 || pkz_val_doc(&doc, PKZ_FMT_JSON, json, n) < 0) {
		return -EINVAL;
	}
	if (pkz_get_str(&doc, "alg", s, sizeof(s)) < 0 || strcmp(s, "ES256") != 0) {
		return -EACCES;
	}

	ret = b64url_decode(dot1 + 1, dot2 - dot1 - 1, (uint8_t *)json, sizeof(json) - 1, &n);
	if (ret < 0 || pkz_val_doc(&doc, PKZ_FMT_JSON, json, n) < 0) {
		return -EINVAL;
	}
	if (pkz_get_str(&doc, "iss", s, sizeof(s)) < 0 || strcmp(s, "parkeze-net") != 0 ||
	    pkz_get_str(&doc, "aud", s, sizeof(s)) < 0 || strcmp(s, aud) != 0) {
		return -EACCES;
	}
	if (pkz_get_num(&doc, "exp", &exp) < 0 || (double)now >= exp + SKEW_S ||
	    (pkz_get_num(&doc, "iat", &iat) == 0 && iat > (double)now + SKEW_S)) {
		return -ETIMEDOUT;
	}
	if (pkz_get_str(&doc, "role", s, sizeof(s)) < 0) {
		return -EACCES;
	}
	out->role = role_of(s);
	if (out->role == PKZ_ROLE_NONE) {
		return -EACCES;
	}
	out->sub[0] = out->name[0] = '\0';
	(void)pkz_get_str(&doc, "sub", out->sub, sizeof(out->sub));
	(void)pkz_get_str(&doc, "name", out->name, sizeof(out->name));
	out->exp = (int64_t)exp;
	return 0;
}

int pkz_assertion_verify(const char *token, size_t len, struct pkz_assertion *out)
{
	psa_key_id_t key;

	if (!pkz_creds.enrolled) {
		return -ENOENT;
	}
	if (!pkz_time_ok()) {
		return -EAGAIN;
	}
	key = pkz_creds_assertion_key();
	if (key == 0) {
		return -ENOENT;
	}
	return pkz_assertion_verify_with(key, pkz_creds.eui, pkz_now_ms() / 1000, token, len, out);
}

/*
 * The local password is kept as PBKDF2-HMAC-SHA256 over a random salt. The
 * last password that checked out is remembered by its SHA-256, so a web UI
 * that sends Basic credentials with every request pays for PBKDF2 once.
 */
#define PW_ITERATIONS 4096

struct pw_kept {
	uint8_t salt[16];
	uint8_t hash[32];
};

static struct pw_kept pw;
static bool pw_set;
static uint8_t pw_last_good[32];
static bool pw_last_valid;
static K_MUTEX_DEFINE(pw_mtx);

static int pw_load(const char *name, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	ssize_t n = read_cb(cb_arg, &pw, sizeof(pw));

	pw_set = n == sizeof(pw);
	return n < 0 ? n : 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(pkz_pw, "pkz/pw", NULL, pw_load, NULL, NULL);

static int pbkdf2(const uint8_t salt[16], const char *password, size_t len, uint8_t out[32])
{
	psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
	psa_status_t st;

	st = psa_key_derivation_setup(&op, PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256));
	if (st == PSA_SUCCESS) {
		st = psa_key_derivation_input_integer(&op, PSA_KEY_DERIVATION_INPUT_COST,
						      PW_ITERATIONS);
	}
	if (st == PSA_SUCCESS) {
		st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, 16);
	}
	if (st == PSA_SUCCESS) {
		st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_PASSWORD,
						    (const uint8_t *)password, len);
	}
	if (st == PSA_SUCCESS) {
		st = psa_key_derivation_output_bytes(&op, out, 32);
	}
	psa_key_derivation_abort(&op);
	return st == PSA_SUCCESS ? 0 : -EIO;
}

int pkz_local_password_set(const char *password)
{
	struct pw_kept next;
	int ret;

	if (strlen(password) < 8) {
		return -EINVAL;
	}
	if (psa_generate_random(next.salt, sizeof(next.salt)) != PSA_SUCCESS) {
		return -EIO;
	}
	ret = pbkdf2(next.salt, password, strlen(password), next.hash);
	ret = ret ?: settings_save_one("pkz/pw", &next, sizeof(next));
	if (ret == 0) {
		k_mutex_lock(&pw_mtx, K_FOREVER);
		pw = next;
		pw_set = true;
		pw_last_valid = false;
		k_mutex_unlock(&pw_mtx);
	}
	return ret;
}

bool pkz_local_password_is_set(void)
{
	return pw_set;
}

bool pkz_local_password_check(const char *password, size_t len)
{
	uint8_t digest[32];
	uint8_t derived[32];
	size_t dlen;
	bool ok = false;

	if (!pw_set) {
		return false;
	}
	if (psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)password, len, digest,
			     sizeof(digest), &dlen) != PSA_SUCCESS) {
		return false;
	}
	k_mutex_lock(&pw_mtx, K_FOREVER);
	if (pw_last_valid && mbedtls_ct_memcmp(digest, pw_last_good, sizeof(digest)) == 0) {
		ok = true;
	} else if (pbkdf2(pw.salt, password, len, derived) == 0 &&
		   mbedtls_ct_memcmp(derived, pw.hash, sizeof(derived)) == 0) {
		memcpy(pw_last_good, digest, sizeof(digest));
		pw_last_valid = true;
		ok = true;
	}
	k_mutex_unlock(&pw_mtx);
	return ok;
}

#ifdef CONFIG_PKZ_HTTP_AUTH
HTTP_SERVER_REGISTER_HEADER_CAPTURE(pkz_hdr_assertion, "X-Parkeze-Assertion");
HTTP_SERVER_REGISTER_HEADER_CAPTURE(pkz_hdr_authorization, "Authorization");

static const char *header(const struct http_request_ctx *req, const char *name)
{
	for (size_t i = 0; i < req->header_count; i++) {
		if (strcasecmp(req->headers[i].name, name) == 0) {
			return req->headers[i].value;
		}
	}
	return NULL;
}

int pkz_http_authorize(const struct http_request_ctx *req, enum pkz_role *role, bool *local)
{
	const char *v = header(req, "X-Parkeze-Assertion");
	struct pkz_assertion a;
	uint8_t creds[128];
	size_t n;

	if (v != NULL) {
		if (pkz_assertion_verify(v, strlen(v), &a) == 0) {
			*role = a.role;
			*local = false;
			return 0;
		}
		/* A bad assertion is not a reason to try the password. */
		return -EACCES;
	}

	v = header(req, "Authorization");
	if (v == NULL || strncasecmp(v, "Basic ", 6) != 0 ||
	    base64_decode(creds, sizeof(creds) - 1, &n, (const uint8_t *)v + 6,
			  strlen(v + 6)) != 0) {
		return -EACCES;
	}
	creds[n] = '\0';
	/* user:password; the user name is not checked, there is one local account. */
	v = strchr((const char *)creds, ':');
	if (v == NULL || !pkz_local_password_check(v + 1, n - (v + 1 - (const char *)creds))) {
		return -EACCES;
	}
	*role = PKZ_ROLE_OWNER;
	*local = true;
	return 0;
}
#endif /* CONFIG_PKZ_HTTP_AUTH */
