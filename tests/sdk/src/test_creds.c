/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/ztest.h>

#include "internal.h"

ZTEST(sdk, test_device_key_and_csr)
{
	static char pem[1024];
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;

	zassert_ok(psa_crypto_init());
	zassert_ok(pkz_csr(0, pem, sizeof(pem)));
	zassert_ok(strncmp(pem, "-----BEGIN CERTIFICATE REQUEST-----", 35));
	zassert_not_null(strstr(pem, "-----END CERTIFICATE REQUEST-----"));

	/* Persistent, so it survives a reboot; a new CSR replaces it. */
	zassert_equal(psa_get_key_attributes(pkz_key_id(0), &attr), PSA_SUCCESS);
	zassert_equal(psa_get_key_lifetime(&attr), PSA_KEY_LIFETIME_PERSISTENT);
	psa_reset_key_attributes(&attr);
	zassert_ok(pkz_csr(0, pem, sizeof(pem)));

	/* The renewal slot is a key of its own. */
	zassert_ok(pkz_csr(1, pem, sizeof(pem)));
	zassert_not_equal(pkz_key_id(0), pkz_key_id(1));
	zassert_equal(psa_destroy_key(pkz_key_id(0)), PSA_SUCCESS);
	zassert_equal(psa_destroy_key(pkz_key_id(1)), PSA_SUCCESS);
}
