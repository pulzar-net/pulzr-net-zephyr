/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Store and forward. Every up batch and event is written to an FCB before it
 * is published, and published from there oldest first, one at a time. A
 * sector is erased once everything in it was acknowledged. After a reboot the
 * whole store is replayed: the network drops a seq it already took, so the
 * duplicates cost bandwidth, not correctness, and no acknowledgement position
 * has to be written to flash.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/fs/fcb.h>
#include <zephyr/logging/log.h>
#include <zephyr/settings/settings.h>
#include <zephyr/storage/flash_map.h>

#include "internal.h"

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

#if !defined(CONFIG_FLASH_MAP) || !defined(CONFIG_SETTINGS)
#error "Parkeze Net needs CONFIG_FLASH_MAP and CONFIG_SETTINGS"
#endif

/* The partition labelled pkz_store_partition, unless a chosen node names another. */
#if DT_HAS_CHOSEN(parkeze_store_partition)
#define STORE_NODE DT_CHOSEN(parkeze_store_partition)
#elif DT_NODE_EXISTS(DT_NODELABEL(pkz_store_partition))
#define STORE_NODE DT_NODELABEL(pkz_store_partition)
#else
#error "Give the store a flash partition labelled pkz_store_partition"
#endif
#define STORE_ID                                                                           \
	COND_CODE_1(DT_NODE_HAS_COMPAT(STORE_NODE, zephyr_mapped_partition),               \
		    (DT_MAPPED_PARTITION_ID(STORE_NODE)), (DT_FIXED_PARTITION_ID(STORE_NODE)))

#define STORE_MAGIC 0x504b5a31 /* "PKZ1" */

static struct fcb fcb;
static struct flash_sector sectors[CONFIG_PKZ_STORE_MAX_SECTORS];
/* The last acknowledged record; fe_sector NULL means none since the oldest. */
static struct fcb_entry cursor;
/* The record pkz_store_peek() returned, acknowledged by pkz_store_ack(). */
static struct fcb_entry peeked;
static uint32_t pending;
static uint32_t dropped;
static K_MUTEX_DEFINE(store_mtx);

/* Records are built here: the kind byte, the message, padding to the flash's write size. */
static uint8_t rec_buf[CONFIG_PKZ_MSG_BUF_SIZE + 64] __aligned(8);

static bool after_cursor(const struct fcb_entry *e)
{
	if (cursor.fe_sector == NULL) {
		return true;
	}
	if (e->fe_sector != cursor.fe_sector) {
		/* Sectors run from the oldest; compare their distance from it. */
		uint32_t base = fcb.f_oldest - fcb.f_sectors;
		uint32_t a = (e->fe_sector - fcb.f_sectors + fcb.f_sector_cnt - base) %
			     fcb.f_sector_cnt;
		uint32_t c = (cursor.fe_sector - fcb.f_sectors + fcb.f_sector_cnt - base) %
			     fcb.f_sector_cnt;

		return a > c;
	}
	return e->fe_elem_off > cursor.fe_elem_off;
}

static uint32_t count_pending(struct flash_sector *only)
{
	struct fcb_entry e = {0};
	uint32_t n = 0;

	while (fcb_getnext(&fcb, &e) == 0) {
		if ((only == NULL || e.fe_sector == only) && after_cursor(&e)) {
			n++;
		}
	}
	return n;
}

int pkz_store_init(void)
{
	uint32_t cnt = ARRAY_SIZE(sectors);
	int ret;

	ret = flash_area_get_sectors(STORE_ID, &cnt, sectors);
	if (ret < 0 && ret != -ENOMEM) {
		LOG_ERR("store sectors: %d", ret);
		return ret;
	}
	if (cnt < 2) {
		LOG_ERR("the store needs at least 2 sectors");
		return -EINVAL;
	}

	fcb.f_magic = STORE_MAGIC;
	fcb.f_version = 1;
	fcb.f_sector_cnt = cnt;
	fcb.f_scratch_cnt = 0;
	fcb.f_sectors = sectors;

	ret = fcb_init(STORE_ID, &fcb);
	if (ret < 0) {
		/* Something else's data, or a format from before: start empty. */
		const struct flash_area *fa;

		LOG_WRN("store unreadable (%d), clearing it", ret);
		ret = flash_area_open(STORE_ID, &fa);
		if (ret == 0) {
			ret = flash_area_flatten(fa, 0, fa->fa_size);
			flash_area_close(fa);
		}
		if (ret == 0) {
			ret = fcb_init(STORE_ID, &fcb);
		}
		if (ret < 0) {
			LOG_ERR("store init: %d", ret);
			return ret;
		}
	}

	memset(&cursor, 0, sizeof(cursor));
	pending = count_pending(NULL);
	LOG_INF("store: %u sectors, %u records to send", cnt, pending);
	return 0;
}

/* Erase the oldest sector to make room, counting what it held unsent. */
static int drop_oldest(void)
{
	uint32_t lost = count_pending(fcb.f_oldest);
	int ret;

	if (cursor.fe_sector == fcb.f_oldest) {
		memset(&cursor, 0, sizeof(cursor));
	}
	ret = fcb_rotate(&fcb);
	if (ret < 0) {
		return ret;
	}
	dropped += lost;
	pending -= MIN(pending, lost);
	LOG_WRN("store full: dropped %u unsent records", lost);
	return 0;
}

int pkz_store_put(enum pkz_rec_kind kind, pkz_store_enc_t enc, const void *ctx)
{
	struct fcb_entry loc;
	uint32_t seq;
	size_t len;
	size_t padded;
	int ret;

	k_mutex_lock(&store_mtx, K_FOREVER);

	ret = pkz_seq_take(&seq);
	if (ret < 0) {
		goto out;
	}
	rec_buf[0] = kind;
	ret = enc(ctx, seq, &rec_buf[1], CONFIG_PKZ_MSG_BUF_SIZE, &len);
	if (ret < 0) {
		goto out;
	}
	len += 1;

	for (int tries = 0; tries < 2; tries++) {
		ret = fcb_append(&fcb, len, &loc);
		if (ret != -ENOSPC) {
			break;
		}
		ret = drop_oldest();
		if (ret < 0) {
			goto out;
		}
	}
	if (ret < 0) {
		LOG_ERR("store append: %d", ret);
		goto out;
	}

	/* The flash writes whole blocks; FCB reserved the rounded-up length. */
	padded = ROUND_UP(len, MAX(fcb.f_align, 1));
	memset(&rec_buf[len], fcb.f_erase_value, padded - len);
	ret = fcb_flash_write(&fcb, loc.fe_sector, loc.fe_data_off, rec_buf, padded);
	if (ret == 0) {
		ret = fcb_append_finish(&fcb, &loc);
	}
	if (ret == 0) {
		pending++;
	}
out:
	k_mutex_unlock(&store_mtx);
	if (ret == 0) {
		pkz_signal(PKZ_F_STORE);
	}
	return ret;
}

int pkz_store_peek(enum pkz_rec_kind *kind, uint8_t *buf, size_t size, size_t *len)
{
	int ret;
	uint8_t k;

	k_mutex_lock(&store_mtx, K_FOREVER);
	peeked = cursor;
	ret = fcb_getnext(&fcb, &peeked);
	if (ret != 0) {
		ret = -ENOENT;
		goto out;
	}
	if (peeked.fe_data_len < 1 || peeked.fe_data_len - 1 > size) {
		/* Cannot be sent; skip it rather than stall the store. */
		LOG_ERR("store: skipping a record of %u bytes", peeked.fe_data_len);
		cursor = peeked;
		pending -= MIN(pending, 1);
		ret = -EAGAIN;
		goto out;
	}
	ret = fcb_flash_read(&fcb, peeked.fe_sector, peeked.fe_data_off, &k, 1);
	if (ret == 0) {
		ret = fcb_flash_read(&fcb, peeked.fe_sector, peeked.fe_data_off + 1, buf,
				     peeked.fe_data_len - 1);
	}
	*kind = k;
	*len = peeked.fe_data_len - 1;
out:
	k_mutex_unlock(&store_mtx);
	return ret;
}

void pkz_store_ack(void)
{
	k_mutex_lock(&store_mtx, K_FOREVER);
	if (peeked.fe_sector != NULL && after_cursor(&peeked)) {
		cursor = peeked;
		pending -= MIN(pending, 1);
		/* Erase every sector before the cursor's: all of it was acknowledged. */
		while (fcb.f_oldest != cursor.fe_sector && fcb.f_oldest != fcb.f_active.fe_sector) {
			if (fcb_rotate(&fcb) < 0) {
				break;
			}
		}
	}
	k_mutex_unlock(&store_mtx);
}

void pkz_store_rewind(void)
{
	/* A publish in flight when the session dropped may not have arrived. */
	memset(&peeked, 0, sizeof(peeked));
}

uint32_t pkz_store_pending(void)
{
	return pending;
}

uint32_t pkz_store_dropped(void)
{
	return dropped;
}

/*
 * seq. The settings hold a high-water mark CONFIG_PKZ_SEQ_RESERVE ahead of the
 * last seq handed out, so a reboot resumes past every seq ever used while the
 * flash sees one write per block of seqs.
 */
static uint32_t seq_next;
static uint32_t seq_limit;

int pkz_seq_load(uint32_t stored)
{
	seq_next = stored;
	seq_limit = stored;
	return 0;
}

uint32_t pkz_seq_peek(void)
{
	return seq_next;
}

int pkz_seq_take(uint32_t *seq)
{
	if (seq_next >= seq_limit) {
		uint32_t limit = seq_next + CONFIG_PKZ_SEQ_RESERVE;
		int ret = settings_save_one("pkz/seq", &limit, sizeof(limit));

		if (ret < 0) {
			LOG_ERR("seq save: %d", ret);
			return ret;
		}
		/* Resume past the reserved block after a reboot. */
		seq_limit = limit;
	}
	*seq = seq_next++;
	return 0;
}
