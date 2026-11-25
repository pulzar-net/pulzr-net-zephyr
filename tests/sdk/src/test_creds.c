/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/settings/settings.h>
#include <zephyr/ztest.h>

#include "fixtures.h"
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

/* An enrollment that stored the broker's old name connects to its new one,
 * as saved and as read back at boot. */
ZTEST(sdk, test_old_broker_name)
{
	zassert_ok(pkz_creds_save_enrollment(FIX_EUI, fix_device_cert, fix_broker_ca,
					     "mqtt.parkeze.com", 8883, fix_assertion_pub));
	zassert_ok(strcmp(pkz_creds.host, "mqtt.pulzr.net"));

	pkz_creds.host[0] = '\0';
	zassert_ok(settings_load_subtree("pkz/id"));
	zassert_ok(strcmp(pkz_creds.host, "mqtt.pulzr.net"));

	/* Any other name is left as it was. */
	zassert_ok(pkz_creds_save_enrollment(FIX_EUI, fix_device_cert, fix_broker_ca, "localhost",
					     8883, fix_assertion_pub));
	zassert_ok(strcmp(pkz_creds.host, "localhost"));
}
