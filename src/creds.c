/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The device's identity. Its private key is a persistent PSA key, kept by the
 * secure storage subsystem and never exported: TLS signs with it through
 * TLS_CREDENTIAL_PRIVATE_KEY_PSA. The certificate, the broker's CA chain, the
 * broker and the assertion key from enrollment live in the settings subsystem
 * under pkz/id. Two key slots let a renewed certificate be tried with its new
 * key while the old pair stays until the new one has worked.
 */

#include <errno.h>
#include <string.h>

#include <mbedtls/pk.h>
#include <mbedtls/x509_csr.h>
#include <zephyr/logging/log.h>
#include <zephyr/net/tls_credentials.h>
#include <zephyr/settings/settings.h>

#include "internal.h"

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

#define CERT_MAX 2048
#define CA_MAX 4096
#define AKEY_MAX 256

#define TAG_SESSION (CONFIG_PKZ_SEC_TAG_BASE)
#define TAG_TRIAL (CONFIG_PKZ_SEC_TAG_BASE + 1)
#define TAG_HTTPS (CONFIG_PKZ_SEC_TAG_BASE + 2)

struct pkz_creds pkz_creds;

static char cert[CERT_MAX];
static char trial_cert[CERT_MAX];
static char ca[CA_MAX];
static char akey[AKEY_MAX];
static psa_key_id_t akey_id;

static const unsigned char https_roots[] = {
#include "https_roots.pem.inc"
	0x00
};

psa_key_id_t pkz_key_id(uint8_t slot)
{
	return CONFIG_PKZ_PSA_KEY_ID_BASE + slot;
}

static int read_str(settings_read_cb read_cb, void *cb_arg, size_t len, char *buf, size_t size)
{
	ssize_t n;

	if (len >= size) {
		return -ENOSPC;
	}
	n = read_cb(cb_arg, buf, len);
	buf[MAX(n, 0)] = '\0';
	return n < 0 ? n : 0;
}

static int id_set(const char *name, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	ssize_t n;

	if (settings_name_steq(name, "eui", NULL)) {
		return read_str(read_cb, cb_arg, len, pkz_creds.eui, sizeof(pkz_creds.eui));
	}
	if (settings_name_steq(name, "host", NULL)) {
		return read_str(read_cb, cb_arg, len, pkz_creds.host, sizeof(pkz_creds.host));
	}
	if (settings_name_steq(name, "cert", NULL)) {
		return read_str(read_cb, cb_arg, len, cert, sizeof(cert));
	}
	if (settings_name_steq(name, "trial", NULL)) {
		int ret = read_str(read_cb, cb_arg, len, trial_cert, sizeof(trial_cert));

		pkz_creds.trial = ret == 0 && trial_cert[0] != '\0';
		return ret;
	}
	if (settings_name_steq(name, "ca", NULL)) {
		return read_str(read_cb, cb_arg, len, ca, sizeof(ca));
	}
	if (settings_name_steq(name, "akey", NULL)) {
		return read_str(read_cb, cb_arg, len, akey, sizeof(akey));
	}
	if (settings_name_steq(name, "port", NULL)) {
		n = read_cb(cb_arg, &pkz_creds.port, sizeof(pkz_creds.port));
		return n < 0 ? n : 0;
	}
	if (settings_name_steq(name, "slot", NULL)) {
		n = read_cb(cb_arg, &pkz_creds.key_slot, sizeof(pkz_creds.key_slot));
		return n < 0 ? n : 0;
	}
	return -ENOENT;
}

/*
 * The broker's old name, which an enrollment before it moved stored: the same
 * broker, whose certificate names both. Mapped whenever the identity is
 * loaded rather than rewritten in flash, so a device needs no new enrollment.
 */
#define OLD_BROKER "mqtt.parkeze.com"
#define NEW_BROKER "mqtt.pulzr.net"

static int id_commit(void)
{
	if (strcmp(pkz_creds.host, OLD_BROKER) == 0) {
		strcpy(pkz_creds.host, NEW_BROKER);
	}
	pkz_creds.enrolled = pkz_creds.eui[0] != '\0' && cert[0] != '\0' && ca[0] != '\0' &&
			     pkz_creds.host[0] != '\0';
	return 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(pkz_id, "pkz/id", NULL, id_set, id_commit, NULL);

/* The PEM CSR for the key already in @p id. */
static int write_csr(psa_key_id_t id, char *pem, size_t size)
{
	mbedtls_x509write_csr csr;
	mbedtls_pk_context pk;
	int ret;

	mbedtls_pk_init(&pk);
	mbedtls_x509write_csr_init(&csr);
	ret = mbedtls_pk_wrap_psa(&pk, id);
	if (ret == 0) {
		/* The network ignores the CN and issues the certificate for the EUI. */
		ret = mbedtls_x509write_csr_set_subject_name(&csr, "CN=parkeze-device");
	}
	if (ret == 0) {
		mbedtls_x509write_csr_set_md_alg(&csr, MBEDTLS_MD_SHA256);
		mbedtls_x509write_csr_set_key(&csr, &pk);
		ret = mbedtls_x509write_csr_pem(&csr, (unsigned char *)pem, size);
	}
	mbedtls_x509write_csr_free(&csr);
	mbedtls_pk_free(&pk);
	if (ret != 0) {
		LOG_ERR("CSR: -0x%04x", -ret);
		return -EIO;
	}
	return 0;
}

static int generate(psa_key_id_t id)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_status_t st;

	(void)psa_destroy_key(id);
	psa_set_key_id(&attr, id);
	psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_PERSISTENT);
	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attr, 256);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_SIGN_MESSAGE);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
	st = psa_generate_key(&attr, &id);
	if (st != PSA_SUCCESS) {
		LOG_ERR("key generation: %d", st);
		return -EIO;
	}
	return 0;
}

int pkz_csr(uint8_t slot, char *pem, size_t size)
{
	int ret = generate(pkz_key_id(slot));

	return ret ?: write_csr(pkz_key_id(slot), pem, size);
}

int pkz_csr_keep(uint8_t slot, char *pem, size_t size)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t id = pkz_key_id(slot);
	int ret = 0;

	if (psa_get_key_attributes(id, &attr) != PSA_SUCCESS) {
		ret = generate(id);
	}
	psa_reset_key_attributes(&attr);
	return ret ?: write_csr(id, pem, size);
}

static int save_str(const char *key, const char *val)
{
	return settings_save_one(key, val, strlen(val));
}

int pkz_creds_save_enrollment(const char *eui, const char *c, const char *chain, const char *host,
			      uint16_t port, const char *assertion_key)
{
	int ret;

	if (strlen(c) >= sizeof(cert) || strlen(chain) >= sizeof(ca) ||
	    strlen(assertion_key) >= sizeof(akey) || strlen(host) >= sizeof(pkz_creds.host) ||
	    strlen(eui) != 16) {
		return -ENOSPC;
	}
	strcpy(cert, c);
	strcpy(ca, chain);
	strcpy(akey, assertion_key);
	strcpy(pkz_creds.host, host);
	strcpy(pkz_creds.eui, eui);
	pkz_creds.port = port;
	pkz_creds.key_slot = 0;
	pkz_creds.trial = false;

	ret = save_str("pkz/id/eui", eui);
	ret = ret ?: save_str("pkz/id/cert", cert);
	ret = ret ?: save_str("pkz/id/ca", ca);
	ret = ret ?: save_str("pkz/id/akey", akey);
	ret = ret ?: save_str("pkz/id/host", host);
	ret = ret ?: settings_save_one("pkz/id/port", &port, sizeof(port));
	ret = ret ?: settings_save_one("pkz/id/slot", &pkz_creds.key_slot, 1);
	ret = ret ?: settings_delete("pkz/id/trial");
	if (ret == 0) {
		if (akey_id != 0) {
			psa_destroy_key(akey_id);
			akey_id = 0;
		}
		id_commit();
	}
	return ret;
}

int pkz_creds_set_trial(const char *c)
{
	if (strlen(c) >= sizeof(trial_cert)) {
		return -ENOSPC;
	}
	strcpy(trial_cert, c);
	pkz_creds.trial = true;
	return save_str("pkz/id/trial", trial_cert);
}

int pkz_creds_commit_trial(void)
{
	uint8_t old = pkz_creds.key_slot;
	uint8_t slot = old ^ 1;
	int ret;

	strcpy(cert, trial_cert);
	ret = save_str("pkz/id/cert", cert);
	ret = ret ?: settings_save_one("pkz/id/slot", &slot, 1);
	if (ret < 0) {
		return ret;
	}
	pkz_creds.key_slot = slot;
	pkz_creds_drop_trial();
	(void)psa_destroy_key(pkz_key_id(old));
	LOG_INF("renewed certificate in use");
	return 0;
}

void pkz_creds_drop_trial(void)
{
	pkz_creds.trial = false;
	trial_cert[0] = '\0';
	(void)settings_delete("pkz/id/trial");
}

int pkz_creds_forget(void)
{
	for (uint8_t s = 0; s < 2; s++) {
		(void)psa_destroy_key(pkz_key_id(s));
	}
	if (akey_id != 0) {
		psa_destroy_key(akey_id);
		akey_id = 0;
	}
	memset(&pkz_creds, 0, sizeof(pkz_creds));
	cert[0] = ca[0] = akey[0] = trial_cert[0] = '\0';
	return settings_delete("pkz/id/eui") ?: settings_delete("pkz/id/cert");
}

static int add_pair(sec_tag_t tag, const char *c, psa_key_id_t key)
{
	int ret;

	(void)tls_credential_delete(tag, TLS_CREDENTIAL_CA_CERTIFICATE);
	(void)tls_credential_delete(tag, TLS_CREDENTIAL_PUBLIC_CERTIFICATE);
	(void)tls_credential_delete(tag, TLS_CREDENTIAL_PRIVATE_KEY_PSA);

	/* The credential store keeps pointers; key ids are kept in static storage too. */
	static psa_key_id_t ids[2];
	psa_key_id_t *idp = &ids[tag == TAG_TRIAL];

	*idp = key;
	ret = tls_credential_add(tag, TLS_CREDENTIAL_CA_CERTIFICATE, ca, strlen(ca) + 1);
	ret = ret ?: tls_credential_add(tag, TLS_CREDENTIAL_PUBLIC_CERTIFICATE, c, strlen(c) + 1);
	ret = ret ?: tls_credential_add(tag, TLS_CREDENTIAL_PRIVATE_KEY_PSA, idp, sizeof(*idp));
	return ret;
}

int pkz_creds_tls(sec_tag_t *tag)
{
	if (pkz_creds.trial) {
		*tag = TAG_TRIAL;
		return add_pair(TAG_TRIAL, trial_cert, pkz_key_id(pkz_creds.key_slot ^ 1));
	}
	*tag = TAG_SESSION;
	return add_pair(TAG_SESSION, cert, pkz_key_id(pkz_creds.key_slot));
}

int pkz_creds_https_tag(sec_tag_t *tag)
{
	static bool added;
	int ret = 0;

	if (!added) {
		ret = tls_credential_add(TAG_HTTPS, TLS_CREDENTIAL_CA_CERTIFICATE, https_roots,
					 sizeof(https_roots));
		added = ret == 0;
	}
	*tag = TAG_HTTPS;
	return ret;
}

int pkz_assertion_key_import(const char *pem, size_t len, psa_key_id_t *key)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	mbedtls_pk_context pk;
	int ret;

	mbedtls_pk_init(&pk);
	/* The parser wants the terminating NUL counted for PEM. */
	ret = mbedtls_pk_parse_public_key(&pk, (const unsigned char *)pem, len + 1);
	if (ret == 0) {
		ret = mbedtls_pk_get_psa_attributes(&pk, PSA_KEY_USAGE_VERIFY_MESSAGE, &attr);
	}
	if (ret == 0) {
		psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
		ret = mbedtls_pk_import_into_psa(&pk, &attr, key);
	}
	mbedtls_pk_free(&pk);
	return ret == 0 ? 0 : -EINVAL;
}

psa_key_id_t pkz_creds_assertion_key(void)
{
	if (akey_id == 0 && akey[0] != '\0') {
		if (pkz_assertion_key_import(akey, strlen(akey), &akey_id) < 0) {
			LOG_ERR("assertion key unreadable");
			akey_id = 0;
		}
	}
	return akey_id;
}
