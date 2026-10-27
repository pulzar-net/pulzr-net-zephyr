/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/settings/settings.h>
#include <zephyr/ztest.h>

/* The suites share the settings subsystem and the test manifest. */
static void *setup(void)
{
	zassert_ok(settings_subsys_init());
	zassert_ok(settings_load());
	return NULL;
}

ZTEST_SUITE(sdk, NULL, setup, NULL, NULL, NULL);
