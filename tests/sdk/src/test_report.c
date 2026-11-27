/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/ztest.h>

#include "fixtures.h"
#include "internal.h"

/* The test manifest: a.num (deadband 0.5, heartbeat 60 s), b.bool, c.int (heartbeat 120 s). */
#define A 0
#define B 1
#define C 2

static struct pkz_field_state st[3];
static struct pkz_rep rep;
static struct pkz_rep_value out[8];

static void rep_reset(void)
{
	memset(st, 0, sizeof(st));
	rep.fields = pkz_manifest.fields;
	rep.st = st;
	rep.n = pkz_manifest.n_fields;
}

ZTEST(sdk, test_first_value_is_sent)
{
	rep_reset();
	zassert_true(pkz_rep_update(&rep, A, 20.0));
	zassert_equal(pkz_rep_collect(&rep, 1000, out, ARRAY_SIZE(out)), 1);
	zassert_equal(out[0].field, A);
	zassert_equal(out[0].v, 20.0);
	/* Nothing changed, nothing due. */
	zassert_equal(pkz_rep_collect(&rep, 2000, out, ARRAY_SIZE(out)), 0);
}

ZTEST(sdk, test_deadband)
{
	rep_reset();
	pkz_rep_update(&rep, A, 20.0);
	pkz_rep_collect(&rep, 0, out, ARRAY_SIZE(out));

	zassert_false(pkz_rep_update(&rep, A, 20.3), "inside the deadband");
	zassert_false(pkz_rep_update(&rep, A, 19.6), "inside the deadband");
	zassert_true(pkz_rep_update(&rep, A, 20.5), "at the deadband");
	zassert_equal(pkz_rep_collect(&rep, 1000, out, ARRAY_SIZE(out)), 1);
	zassert_equal(out[0].v, 20.5);

	/* Measured from the last value sent, so a slow drift is reported. */
	zassert_false(pkz_rep_update(&rep, A, 20.8));
	zassert_false(pkz_rep_update(&rep, A, 20.9));
	zassert_true(pkz_rep_update(&rep, A, 21.0));
}

ZTEST(sdk, test_back_inside_the_deadband_is_not_sent)
{
	rep_reset();
	pkz_rep_update(&rep, A, 20.0);
	pkz_rep_collect(&rep, 0, out, ARRAY_SIZE(out));
	pkz_rep_update(&rep, A, 21.0);
	pkz_rep_update(&rep, A, 20.1);
	zassert_equal(pkz_rep_collect(&rep, 1000, out, ARRAY_SIZE(out)), 0);
}

ZTEST(sdk, test_bool_and_int_send_any_change)
{
	rep_reset();
	pkz_rep_update(&rep, B, 1);
	pkz_rep_update(&rep, C, 2.4);
	zassert_equal(pkz_rep_collect(&rep, 0, out, ARRAY_SIZE(out)), 2);
	zassert_equal(out[1].v, 2.0, "integers are rounded");

	zassert_false(pkz_rep_update(&rep, B, 5), "any non-zero is true");
	zassert_false(pkz_rep_update(&rep, C, 1.6), "rounds to the same integer");
	zassert_true(pkz_rep_update(&rep, B, 0));
	zassert_true(pkz_rep_update(&rep, C, 3));
}

ZTEST(sdk, test_heartbeat)
{
	rep_reset();
	pkz_rep_update(&rep, A, 20.0);
	pkz_rep_update(&rep, B, 1);
	pkz_rep_update(&rep, C, 7);
	zassert_equal(pkz_rep_collect(&rep, 10000, out, ARRAY_SIZE(out)), 3);
	zassert_equal(pkz_rep_next_due(&rep), 70000, "a.num's 60 s heartbeat");

	zassert_equal(pkz_rep_collect(&rep, 69999, out, ARRAY_SIZE(out)), 0);
	zassert_equal(pkz_rep_collect(&rep, 70000, out, ARRAY_SIZE(out)), 1);
	zassert_equal(out[0].field, A);
	zassert_equal(out[0].v, 20.0, "unchanged, sent for the heartbeat");
	zassert_equal(pkz_rep_next_due(&rep), 130000, "c.int's 120 s is next");

	/* A change resets the field's heartbeat. */
	pkz_rep_update(&rep, A, 30.0);
	zassert_equal(pkz_rep_collect(&rep, 80000, out, ARRAY_SIZE(out)), 1);
	zassert_equal(pkz_rep_next_due(&rep), 130000);
	/* c.int is due; a.num, 50 s into its 60, rides along with it. */
	zassert_equal(pkz_rep_collect(&rep, 130000, out, ARRAY_SIZE(out)), 2);
	zassert_equal(out[0].field, A);
	zassert_equal(out[1].field, C);
	zassert_equal(pkz_rep_next_due(&rep), 190000);
}

ZTEST(sdk, test_heartbeat_rides_along)
{
	rep_reset();
	pkz_rep_update(&rep, B, 1);
	pkz_rep_update(&rep, C, 7);
	pkz_rep_collect(&rep, 0, out, ARRAY_SIZE(out));

	/* Three quarters of c.int's 120 s: not due on its own... */
	zassert_equal(pkz_rep_collect(&rep, 90000, out, ARRAY_SIZE(out)), 0);
	/* ...but it goes with b.bool's change rather than in an entry of its own. */
	pkz_rep_update(&rep, B, 0);
	zassert_equal(pkz_rep_collect(&rep, 90000, out, ARRAY_SIZE(out)), 2);
	zassert_equal(out[1].field, C);
	zassert_equal(out[1].v, 7.0);
	zassert_equal(pkz_rep_next_due(&rep), 210000);
	/* Short of three quarters, it waits. */
	pkz_rep_update(&rep, B, 1);
	zassert_equal(pkz_rep_collect(&rep, 170000, out, ARRAY_SIZE(out)), 1);
	zassert_equal(out[0].field, B);
}

ZTEST(sdk, test_no_heartbeat_before_a_value)
{
	rep_reset();
	zassert_equal(pkz_rep_next_due(&rep), INT64_MAX);
	zassert_equal(pkz_rep_collect(&rep, 1000000, out, ARRAY_SIZE(out)), 0);
}

ZTEST(sdk, test_batch_encodes_like_cbor2)
{
	static struct pkz_batch b;
	struct pkz_rep_value e1[] = { { A, 44.8 }, { B, 1 }, { C, 2 } };
	struct pkz_rep_value e2[] = { { A, 45.1 } };
	uint8_t buf[256];
	size_t len;

	pkz_batch_reset(&b);
	zassert_ok(pkz_batch_add(&b, 1793051880000LL, e1, ARRAY_SIZE(e1)));
	zassert_ok(pkz_batch_add(&b, 1793051940000LL, e2, ARRAY_SIZE(e2)));
	zassert_ok(pkz_batch_encode(&b, pkz_manifest.fields, 4182, buf, sizeof(buf), &len));
	zassert_equal(len, sizeof(fix_up));
	zassert_mem_equal(buf, fix_up, sizeof(fix_up));
}

ZTEST(sdk, test_batch_limits)
{
	static struct pkz_batch b;
	struct pkz_rep_value v[] = { { A, 1 } };
	uint8_t small[16];
	size_t len;

	pkz_batch_reset(&b);
	for (int i = 0; i < CONFIG_PKZ_BATCH_MAX_ENTRIES; i++) {
		zassert_ok(pkz_batch_add(&b, i * 1000, v, 1));
	}
	zassert_true(pkz_batch_full(&b, 1));
	zassert_equal(pkz_batch_add(&b, 0, v, 1), -ENOSPC, "100 entries at most");
	zassert_equal(pkz_batch_encode(&b, pkz_manifest.fields, 1, small, sizeof(small), &len),
		      -ENOMEM);
}

ZTEST(sdk, test_ts_fractions)
{
	uint8_t buf[16];
	struct pkz_writer w;
	struct pkz_val doc, v;

	pkz_writer_init(&w, buf, sizeof(buf));
	pkz_w_map_open(&w, NULL);
	pkz_w_ts(&w, "ts", 1793051880250LL);
	pkz_w_map_close(&w);
	zassert_true(pkz_writer_ok(&w));
	zassert_ok(pkz_val_doc(&doc, PKZ_FMT_CBOR, buf, pkz_writer_len(&w)));
	zassert_ok(pkz_obj_get(&doc, "ts", &v));
	zassert_equal(v.type, PKZ_T_NUMBER);
	zassert_equal(v.num, 1793051880.25);
}

ZTEST(sdk, test_event_encodes_like_cbor2)
{
	extern struct k_msgq pkz_events;
	struct pkz_kv data[] = { PKZ_KV_STR("alarm", "airflow"), PKZ_KV_INT("bit", 3) };
	struct pkz_event_rec ev;
	uint8_t buf[128];
	size_t len;

	k_msgq_purge(&pkz_events);
	zassert_equal(pkz_event("", PKZ_SEV_INFO, data, 2), -EINVAL);
	zassert_ok(pkz_event("ev.one", PKZ_SEV_CRITICAL, data, ARRAY_SIZE(data)));
	zassert_ok(k_msgq_get(&pkz_events, &ev, K_NO_WAIT));
	ev.ts_ms = 1793051880000LL;
	zassert_ok(pkz_event_encode(&ev, 4183, buf, sizeof(buf), &len));
	zassert_equal(len, sizeof(fix_event));
	zassert_mem_equal(buf, fix_event, sizeof(fix_event));
}

ZTEST(sdk, test_numbers_take_the_narrowest_exact_form)
{
	/* {"i": 3, "f": 45.5, "d": 44.8}: an integer, float32, float64. */
	static const uint8_t want[] = {
		0xa3, 0x61, 'i', 0x03,
		0x61, 'f', 0xfa, 0x42, 0x36, 0x00, 0x00,
		0x61, 'd', 0xfb, 0x40, 0x46, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
	};
	uint8_t buf[32];
	struct pkz_writer w;

	pkz_writer_init(&w, buf, sizeof(buf));
	pkz_w_map_open(&w, NULL);
	pkz_w_num(&w, "i", 3.0);
	pkz_w_num(&w, "f", 45.5);
	pkz_w_num(&w, "d", 44.8);
	pkz_w_map_close(&w);
	zassert_true(pkz_writer_ok(&w));
	zassert_equal(pkz_writer_len(&w), sizeof(want));
	zassert_mem_equal(buf, want, sizeof(want));
}
