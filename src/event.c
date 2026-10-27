/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <string.h>

#include <zephyr/logging/log.h>

#include "internal.h"

#ifdef CONFIG_ZBUS
#include <parkeze/pkz_zbus.h>
#endif

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

/*
 * pkz_event() may run in an interrupt-free but arbitrary context, such as a
 * zbus listener in the publisher's thread, so it only copies the event into
 * the queue. The SDK thread gives it a seq and writes it to the store.
 */
K_MSGQ_DEFINE(pkz_events, sizeof(struct pkz_event_rec), CONFIG_PKZ_EVENT_QUEUE, 8);

static const char *const sev_names[] = {
	[PKZ_SEV_INFO] = "info",
	[PKZ_SEV_WARNING] = "warning",
	[PKZ_SEV_CRITICAL] = "critical",
};

int pkz_event(const char *name, const struct pkz_kv *data, size_t n)
{
	struct pkz_event_rec ev = {0};
	size_t used = 0;

	ev.def = pkz_manifest_event(&pkz_manifest, name);
	if (ev.def == NULL) {
		return -ENOENT;
	}
	if (n > ARRAY_SIZE(ev.data)) {
		return -ENOMEM;
	}
	/* Before the clock is set the time is filled in when it is. */
	ev.ts_ms = pkz_time_ok() ? pkz_now_ms() : -k_uptime_get();
	ev.n = n;

	for (size_t i = 0; i < n; i++) {
		ev.data[i] = data[i];
		if (data[i].type == PKZ_T_STRING) {
			size_t len = strlen(data[i].str) + 1;

			if (used + len > sizeof(ev.strs)) {
				return -ENOMEM;
			}
			memcpy(&ev.strs[used], data[i].str, len);
			/* Store the offset; pointers are rebuilt after the copy into the queue. */
			ev.data[i].str = (const char *)(uintptr_t)used;
			used += len;
		}
	}
	if (k_msgq_put(&pkz_events, &ev, K_NO_WAIT) < 0) {
		LOG_WRN("event queue full, %s lost", name);
		return -ENOMEM;
	}
	pkz_signal(PKZ_F_EVENTS);
	return 0;
}

int pkz_event_encode(const struct pkz_event_rec *ev, uint32_t seq, uint8_t *buf, size_t size,
		     size_t *len)
{
	struct pkz_writer w;

	pkz_writer_init(&w, buf, size);
	pkz_w_map_open(&w, NULL);
	pkz_w_int(&w, "seq", seq);
	pkz_w_ts(&w, "ts", ev->ts_ms);
	pkz_w_str(&w, "name", ev->def->name);
	pkz_w_str(&w, "sev", sev_names[ev->def->sev]);
	pkz_w_map_open(&w, "data");
	for (size_t i = 0; i < ev->n; i++) {
		const struct pkz_kv *kv = &ev->data[i];

		switch (kv->type) {
		case PKZ_T_NUMBER:
			pkz_w_num(&w, kv->key, kv->num);
			break;
		case PKZ_T_INT:
			pkz_w_int(&w, kv->key, kv->i);
			break;
		case PKZ_T_BOOL:
			pkz_w_bool(&w, kv->key, kv->b);
			break;
		case PKZ_T_STRING:
			pkz_w_str(&w, kv->key, &ev->strs[(uintptr_t)kv->str]);
			break;
		default:
			pkz_w_null(&w, kv->key);
			break;
		}
	}
	pkz_w_map_close(&w);
	pkz_w_map_close(&w);

	if (!pkz_writer_ok(&w)) {
		return -ENOMEM;
	}
	*len = pkz_writer_len(&w);
	return 0;
}

static int enc_event(const void *ctx, uint32_t seq, uint8_t *buf, size_t size, size_t *len)
{
	return pkz_event_encode(ctx, seq, buf, size, len);
}

void pkz_events_drain(void)
{
	struct pkz_event_rec ev;

	if (!pkz_time_ok()) {
		return;
	}
	while (k_msgq_get(&pkz_events, &ev, K_NO_WAIT) == 0) {
		if (ev.ts_ms < 0) {
			/* Raised before the clock was set: date it from its uptime. */
			ev.ts_ms = pkz_now_ms() - (k_uptime_get() + ev.ts_ms);
		}
		if (pkz_store_put(PKZ_REC_EVENT, enc_event, &ev) < 0) {
			LOG_ERR("event %s not stored", ev.def->name);
		}
	}
}

#ifdef CONFIG_ZBUS
void pkz_zbus_forward(const struct zbus_channel *chan, pkz_zbus_map_t map)
{
	struct pkz_zbus_event ev = {0};

	if (map(chan, zbus_chan_const_msg(chan), &ev)) {
		int ret = pkz_event(ev.name, ev.data, ev.n);

		if (ret < 0) {
			LOG_WRN("zbus event %s: %d", ev.name, ret);
		}
	}
}
#endif

int pkz_manifest_field(const struct pkz_manifest *m, const char *id)
{
	for (size_t i = 0; i < m->n_fields; i++) {
		if (strcmp(m->fields[i].id, id) == 0) {
			return i;
		}
	}
	return -ENOENT;
}

const struct pkz_event_def *pkz_manifest_event(const struct pkz_manifest *m, const char *name)
{
	for (size_t i = 0; i < m->n_events; i++) {
		if (strcmp(m->events[i].name, name) == 0) {
			return &m->events[i];
		}
	}
	return NULL;
}

const struct pkz_command_def *pkz_manifest_command(const struct pkz_manifest *m,
						   const char *name)
{
	for (size_t i = 0; i < m->n_commands; i++) {
		if (strcmp(m->commands[i].name, name) == 0) {
			return &m->commands[i];
		}
	}
	return NULL;
}
