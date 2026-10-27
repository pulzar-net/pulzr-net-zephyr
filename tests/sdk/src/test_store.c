/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/settings/settings.h>
#include <zephyr/ztest.h>

#include "internal.h"

static int enc_text(const void *ctx, uint32_t seq, uint8_t *buf, size_t size, size_t *len)
{
	*len = snprintf((char *)buf, size, "%s:%u", (const char *)ctx, seq);
	return 0;
}

static uint32_t take(void)
{
	uint32_t seq;

	zassert_ok(pkz_seq_take(&seq));
	return seq;
}

ZTEST(sdk, test_seq_survives_a_reboot)
{
	uint32_t a, b, c, after;

	/* As if the device had never sent anything. */
	(void)settings_delete("pkz/seq");
	pkz_seq_load(0);
	a = take();
	b = take();
	c = take();
	zassert_equal(b, a + 1);
	zassert_equal(c, b + 1);

	/* A reboot: the settings come back and seq resumes past every seq used. */
	pkz_seq_load(12345);
	zassert_ok(settings_load_subtree("pkz"));
	after = take();
	zassert_true(after > c, "seq %u after %u", after, c);
	zassert_equal(after, CONFIG_PKZ_SEQ_RESERVE, "past the reserved block");

	/* Within a block, no settings writes: delete it and the counter goes on. */
	zassert_ok(settings_delete("pkz/seq"));
	zassert_equal(take(), after + 1);
}

ZTEST(sdk, test_store_forward_in_order)
{
	enum pkz_rec_kind kind;
	uint8_t buf[64];
	size_t len;
	char want[16];
	uint32_t first;

	zassert_ok(pkz_store_init());
	/* Drain what earlier tests left; a record too big for buf is skipped. */
	for (int ret = 0; ret == 0 || ret == -EAGAIN;) {
		ret = pkz_store_peek(&kind, buf, sizeof(buf), &len);
		if (ret == 0) {
			pkz_store_ack();
		}
	}
	zassert_equal(pkz_store_pending(), 0);

	first = pkz_seq_peek();
	zassert_ok(pkz_store_put(PKZ_REC_UP, enc_text, "up"));
	zassert_ok(pkz_store_put(PKZ_REC_EVENT, enc_text, "ev"));
	zassert_ok(pkz_store_put(PKZ_REC_UP, enc_text, "up"));
	zassert_equal(pkz_store_pending(), 3);

	zassert_ok(pkz_store_peek(&kind, buf, sizeof(buf), &len));
	zassert_equal(kind, PKZ_REC_UP);
	snprintf(want, sizeof(want), "up:%u", first);
	zassert_mem_equal(buf, want, len);

	/* Not acknowledged: the same record again. */
	pkz_store_rewind();
	zassert_ok(pkz_store_peek(&kind, buf, sizeof(buf), &len));
	zassert_mem_equal(buf, want, len);
	pkz_store_ack();

	zassert_ok(pkz_store_peek(&kind, buf, sizeof(buf), &len));
	zassert_equal(kind, PKZ_REC_EVENT);
	snprintf(want, sizeof(want), "ev:%u", first + 1);
	zassert_mem_equal(buf, want, len, "events share seq with up");
	pkz_store_ack();
	zassert_ok(pkz_store_peek(&kind, buf, sizeof(buf), &len));
	pkz_store_ack();
	zassert_equal(pkz_store_pending(), 0);
	zassert_equal(pkz_store_peek(&kind, buf, sizeof(buf), &len), -ENOENT);
}

ZTEST(sdk, test_store_replays_after_a_reboot)
{
	enum pkz_rec_kind kind;
	static uint8_t buf[1024];
	size_t len;

	zassert_ok(pkz_store_put(PKZ_REC_UP, enc_text, "kept"));
	/* A reboot forgets what was acknowledged; the network drops repeats by seq. */
	zassert_ok(pkz_store_init());
	zassert_true(pkz_store_pending() >= 1);
	zassert_ok(pkz_store_peek(&kind, buf, sizeof(buf), &len));
}

ZTEST(sdk, test_store_full_drops_the_oldest)
{
	static uint8_t big[900];
	enum pkz_rec_kind kind;
	uint8_t buf[sizeof(big) + 16];
	size_t len;
	uint32_t before = pkz_store_dropped();

	memset(big, 'x', sizeof(big) - 1);
	zassert_ok(pkz_store_init());
	/* Far more than the test partition holds, all unsent. */
	for (int i = 0; i < 80; i++) {
		zassert_ok(pkz_store_put(PKZ_REC_UP, enc_text, big), "put %d", i);
	}
	zassert_true(pkz_store_dropped() > before, "the oldest went to make room");
	zassert_ok(pkz_store_peek(&kind, buf, sizeof(buf), &len));
	zassert_true(pkz_store_pending() > 0);
}
