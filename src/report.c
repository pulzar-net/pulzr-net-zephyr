/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Deadband, heartbeat and batching. Nothing here touches the clock, the store
 * or the network, so the unit tests drive it with explicit times.
 */

#include <errno.h>
#include <math.h>
#include <string.h>

#include "internal.h"

bool pkz_rep_update(struct pkz_rep *r, size_t idx, double v)
{
	const struct pkz_field *f = &r->fields[idx];
	struct pkz_field_state *s = &r->st[idx];

	if (f->type == PKZ_FIELD_BOOL) {
		v = v != 0.0 ? 1.0 : 0.0;
	} else if (f->type == PKZ_FIELD_INT) {
		v = round(v);
	}
	s->cur = v;
	s->has_cur = true;

	if (!s->sent) {
		s->dirty = true;
	} else if (f->type == PKZ_FIELD_NUMBER && f->deadband > 0.0) {
		/* Against the last value sent, so a slow drift is still reported. */
		s->dirty = fabs(v - s->last_sent) >= f->deadband;
	} else {
		s->dirty = v != s->last_sent;
	}
	return s->dirty;
}

/* Due once its heartbeat has passed; with `early`, once three quarters of it
 * has. */
static bool heartbeat_due(const struct pkz_field *f, const struct pkz_field_state *s,
			  int64_t now_ms, bool early)
{
	int64_t hb = (int64_t)f->heartbeat * 1000;

	return f->heartbeat != 0 && s->has_cur && s->sent &&
	       now_ms - s->sent_ms >= (early ? hb - hb / 4 : hb);
}

static bool owed(const struct pkz_rep *r, size_t i, int64_t now_ms, bool early)
{
	return (r->st[i].has_cur && r->st[i].dirty) ||
	       heartbeat_due(&r->fields[i], &r->st[i], now_ms, early);
}

/*
 * An entry costs some 16 bytes of its own (its map, ts and v) and is a frame
 * of its own in Pulzr, so a heartbeat in its last quarter rides along with an
 * entry that is going anyway rather than making one later. Heartbeats that
 * ride together stay together, so a device's heartbeats gather into a few
 * entries instead of one per field.
 */
size_t pkz_rep_collect(struct pkz_rep *r, int64_t now_ms, struct pkz_rep_value *out, size_t max)
{
	size_t n = 0;
	bool going = false;

	for (size_t i = 0; i < r->n && !going; i++) {
		going = owed(r, i, now_ms, false);
	}
	if (!going) {
		return 0;
	}
	for (size_t i = 0; i < r->n && n < max; i++) {
		struct pkz_field_state *s = &r->st[i];

		if (!owed(r, i, now_ms, true)) {
			continue;
		}
		out[n].field = i;
		out[n].v = s->cur;
		n++;
		s->last_sent = s->cur;
		s->sent_ms = now_ms;
		s->sent = true;
		s->dirty = false;
	}
	return n;
}

int64_t pkz_rep_next_due(const struct pkz_rep *r)
{
	int64_t due = INT64_MAX;

	for (size_t i = 0; i < r->n; i++) {
		const struct pkz_field_state *s = &r->st[i];
		const struct pkz_field *f = &r->fields[i];

		if (f->heartbeat != 0 && s->has_cur && s->sent) {
			due = MIN(due, s->sent_ms + (int64_t)f->heartbeat * 1000);
		}
	}
	return due;
}

bool pkz_rep_pending(const struct pkz_rep *r)
{
	for (size_t i = 0; i < r->n; i++) {
		if (r->st[i].has_cur && r->st[i].dirty) {
			return true;
		}
	}
	return false;
}

void pkz_batch_reset(struct pkz_batch *b)
{
	b->n_entries = 0;
	b->n_vals = 0;
}

int pkz_batch_add(struct pkz_batch *b, int64_t ts_ms, const struct pkz_rep_value *v, size_t n)
{
	if (n == 0) {
		return 0;
	}
	if (b->n_entries >= ARRAY_SIZE(b->entries) || b->n_vals + n > ARRAY_SIZE(b->vals)) {
		return -ENOSPC;
	}
	b->entries[b->n_entries].ts_ms = ts_ms;
	b->entries[b->n_entries].first = b->n_vals;
	b->entries[b->n_entries].n = n;
	b->n_entries++;
	memcpy(&b->vals[b->n_vals], v, n * sizeof(*v));
	b->n_vals += n;
	return 0;
}

bool pkz_batch_full(const struct pkz_batch *b, size_t next_vals)
{
	return b->n_entries >= ARRAY_SIZE(b->entries) ||
	       b->n_vals + next_vals > ARRAY_SIZE(b->vals);
}

bool pkz_w_ts(struct pkz_writer *w, const char *key, int64_t ts_ms)
{
	/* Whole seconds go as integers; the protocol allows fractions. */
	if (ts_ms % 1000 == 0) {
		return pkz_w_int(w, key, ts_ms / 1000);
	}
	return pkz_w_num(w, key, (double)ts_ms / 1000.0);
}

static bool w_reading(struct pkz_writer *w, const struct pkz_field *f, double v)
{
	switch (f->type) {
	case PKZ_FIELD_BOOL:
		return pkz_w_bool(w, f->id, v != 0.0);
	case PKZ_FIELD_INT:
		return pkz_w_int(w, f->id, (int64_t)v);
	default:
		return pkz_w_num(w, f->id, v);
	}
}

int pkz_batch_encode(const struct pkz_batch *b, const struct pkz_field *fields, uint32_t seq,
		     uint8_t *buf, size_t size, size_t *len)
{
	struct pkz_writer w;

	pkz_writer_init(&w, buf, size);
	pkz_w_map_open(&w, NULL);
	pkz_w_int(&w, "seq", seq);
	pkz_w_arr_open(&w, "r");
	for (size_t e = 0; e < b->n_entries; e++) {
		const struct pkz_batch_entry *en = &b->entries[e];

		pkz_w_map_open(&w, NULL);
		pkz_w_ts(&w, "ts", en->ts_ms);
		pkz_w_map_open(&w, "v");
		for (size_t i = 0; i < en->n; i++) {
			const struct pkz_rep_value *rv = &b->vals[en->first + i];

			w_reading(&w, &fields[rv->field], rv->v);
		}
		pkz_w_map_close(&w);
		pkz_w_map_close(&w);
	}
	pkz_w_arr_close(&w);
	pkz_w_map_close(&w);

	if (!pkz_writer_ok(&w)) {
		return -ENOMEM;
	}
	*len = pkz_writer_len(&w);
	return 0;
}
