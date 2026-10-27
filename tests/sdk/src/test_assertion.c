/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/ztest.h>
#include <parkeze/pkz_auth.h>

#include "fixtures.h"

static psa_key_id_t key;

static int verify(const char *token, int64_t now, struct pkz_assertion *a)
{
	if (key == 0) {
		zassert_ok(psa_crypto_init());
		zassert_ok(pkz_assertion_key_import(fix_assertion_pub, strlen(fix_assertion_pub),
						    &key));
	}
	return pkz_assertion_verify_with(key, FIX_EUI, now, token, strlen(token), a);
}

ZTEST(sdk, test_assertion_valid)
{
	struct pkz_assertion a;

	zassert_ok(verify(FIX_JWT_OPERATOR, FIX_NOW, &a));
	zassert_equal(a.role, PKZ_ROLE_OPERATOR);
	zassert_str_equal(a.sub, "u-123");
	zassert_str_equal(a.name, "A. Technician");
	zassert_equal(a.exp, FIX_NOW + 40);

	zassert_ok(verify(FIX_JWT_VIEWER, FIX_NOW, &a));
	zassert_equal(a.role, PKZ_ROLE_VIEWER);
}

ZTEST(sdk, test_assertion_expiry)
{
	struct pkz_assertion a;

	/* exp is FIX_NOW + 40; clocks may be 30 s apart. */
	zassert_ok(verify(FIX_JWT_OPERATOR, FIX_NOW + 69, &a));
	zassert_equal(verify(FIX_JWT_OPERATOR, FIX_NOW + 70, &a), -ETIMEDOUT);
	zassert_equal(verify(FIX_JWT_OPERATOR, FIX_NOW + 3600, &a), -ETIMEDOUT);
	/* Issued (iat FIX_NOW - 20) well after the device's clock. */
	zassert_equal(verify(FIX_JWT_OPERATOR, FIX_NOW - 51, &a), -ETIMEDOUT);
}

ZTEST(sdk, test_assertion_refusals)
{
	struct pkz_assertion a;

	zassert_equal(verify(FIX_JWT_WRONG_AUD, FIX_NOW, &a), -EACCES, "another device's");
	zassert_equal(verify(FIX_JWT_WRONG_ISS, FIX_NOW, &a), -EACCES);
	zassert_equal(verify(FIX_JWT_BAD_ROLE, FIX_NOW, &a), -EACCES);
	zassert_equal(verify(FIX_JWT_OTHER_KEY, FIX_NOW, &a), -EACCES, "signed by another key");
	zassert_equal(verify(FIX_JWT_TAMPERED, FIX_NOW, &a), -EACCES);
	zassert_equal(verify(FIX_JWT_HS256, FIX_NOW, &a), -EACCES, "only ES256");
	zassert_equal(verify("not.a-token", FIX_NOW, &a), -EINVAL);
	zassert_equal(verify("", FIX_NOW, &a), -EINVAL);
}

ZTEST(sdk, test_local_password)
{
	zassert_equal(pkz_local_password_set("short"), -EINVAL);
	zassert_ok(pkz_local_password_set("correct horse"));
	zassert_true(pkz_local_password_is_set());
	zassert_true(pkz_local_password_check("correct horse", 13));
	zassert_true(pkz_local_password_check("correct horse", 13), "remembered");
	zassert_false(pkz_local_password_check("correct horsE", 13));
	zassert_false(pkz_local_password_check("correct hors", 12));
}
