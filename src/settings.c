/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The device owns its settings (protocol section 4): they live in the settings
 * subsystem under pkz/cfg/<key>, the schema from device.json decides what is
 * accepted, and the retained settings document mirrors them. settings.set is
 * all or nothing, so a refused key leaves every setting as it was.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/logging/log.h>
#include <zephyr/settings/settings.h>

#include "internal.h"

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

#define CFG_MAX CONFIG_PKZ_SETTINGS_MAX

struct cfg_val {
	bool set;
	double num;
	char str[CONFIG_PKZ_SETTING_STR_MAX + 1];
};

static struct cfg_val vals[CFG_MAX];
static uint32_t version;
static char by[33] = "local";
static K_MUTEX_DEFINE(cfg_mtx);

static const struct pkz_schema *schema(void)
{
	return pkz_manifest.settings;
}

static int prop_index(const char *key, size_t len)
{
	const struct pkz_schema_prop *p = pkz_schema_prop(schema(), key, len);

	return p == NULL ? -ENOENT : p - schema()->props;
}

static int cfg_set(const char *name, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	const char *next;
	int i;
	ssize_t n;

	if (settings_name_steq(name, "v", &next) && next == NULL) {
		n = read_cb(cb_arg, &version, sizeof(version));
		return n < 0 ? n : 0;
	}
	if (settings_name_steq(name, "by", &next) && next == NULL) {
		n = read_cb(cb_arg, by, MIN(len, sizeof(by) - 1));
		by[MAX(n, 0)] = '\0';
		return n < 0 ? n : 0;
	}
	if (!settings_name_steq(name, "k", &next) || next == NULL) {
		return -ENOENT;
	}
	i = prop_index(next, strlen(next));
	if (i < 0 || i >= CFG_MAX) {
		/* A setting the new firmware's schema dropped. */
		return 0;
	}
	if (schema()->props[i].type == PKZ_T_STRING) {
		n = read_cb(cb_arg, vals[i].str, MIN(len, sizeof(vals[i].str) - 1));
		vals[i].str[MAX(n, 0)] = '\0';
	} else {
		n = read_cb(cb_arg, &vals[i].num, sizeof(vals[i].num));
	}
	vals[i].set = n >= 0;
	return n < 0 ? n : 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(pkz_cfg, "pkz/cfg", NULL, cfg_set, NULL, NULL);

static int save(int i)
{
	char name[64];
	const struct pkz_schema_prop *p = &schema()->props[i];

	snprintf(name, sizeof(name), "pkz/cfg/k/%s", p->name);
	if (p->type == PKZ_T_STRING) {
		return settings_save_one(name, vals[i].str, strlen(vals[i].str));
	}
	return settings_save_one(name, &vals[i].num, sizeof(vals[i].num));
}

static int bump(const char *who)
{
	version++;
	strncpy(by, who, sizeof(by) - 1);
	by[sizeof(by) - 1] = '\0';
	(void)settings_save_one("pkz/cfg/by", by, strlen(by));
	return settings_save_one("pkz/cfg/v", &version, sizeof(version));
}

/* A value or the schema's default; false if neither. */
static bool current(int i, struct cfg_val *out)
{
	const struct pkz_schema_prop *p = &schema()->props[i];

	if (vals[i].set) {
		*out = vals[i];
		return true;
	}
	if (!p->has_default) {
		return false;
	}
	out->num = p->dflt;
	if (p->type == PKZ_T_STRING) {
		strncpy(out->str, p->dflt_str, sizeof(out->str) - 1);
		out->str[sizeof(out->str) - 1] = '\0';
	}
	return true;
}

static int get(const char *key, enum pkz_type type, struct cfg_val *out)
{
	int i = prop_index(key, strlen(key));
	bool ok;

	if (i < 0) {
		return -ENOENT;
	}
	if (schema()->props[i].type != type &&
	    !(type == PKZ_T_NUMBER && schema()->props[i].type == PKZ_T_INT)) {
		return -EINVAL;
	}
	k_mutex_lock(&cfg_mtx, K_FOREVER);
	ok = current(i, out);
	k_mutex_unlock(&cfg_mtx);
	return ok ? 0 : -ENODATA;
}

int pkz_setting_num(const char *key, double *out)
{
	struct cfg_val v;
	int ret = get(key, PKZ_T_NUMBER, &v);

	if (ret == 0) {
		*out = v.num;
	}
	return ret;
}

int pkz_setting_bool(const char *key, bool *out)
{
	struct cfg_val v;
	int ret = get(key, PKZ_T_BOOL, &v);

	if (ret == 0) {
		*out = v.num != 0.0;
	}
	return ret;
}

int pkz_setting_str(const char *key, char *buf, size_t size)
{
	struct cfg_val v;
	int ret = get(key, PKZ_T_STRING, &v);

	if (ret == 0) {
		if (strlen(v.str) >= size) {
			return -ENOSPC;
		}
		strcpy(buf, v.str);
	}
	return ret;
}

/* Check one value and, if @p apply, take it into @p dst. */
static bool take(int i, const struct pkz_val *v, struct cfg_val *dst)
{
	const struct pkz_schema_prop *p = &schema()->props[i];

	if (!pkz_schema_prop_ok(p, v)) {
		return false;
	}
	if (p->type == PKZ_T_STRING) {
		return pkz_val_str(v, dst->str, sizeof(dst->str)) >= 0;
	}
	dst->num = p->type == PKZ_T_BOOL ? (v->b ? 1.0 : 0.0) : v->num;
	return true;
}

static int set_local(const char *key, const struct pkz_val *v)
{
	int i = prop_index(key, strlen(key));
	struct cfg_val nv = {.set = true};
	int ret;

	if (i < 0) {
		return -ENOENT;
	}
	if (!take(i, v, &nv)) {
		return -EINVAL;
	}
	k_mutex_lock(&cfg_mtx, K_FOREVER);
	vals[i] = nv;
	ret = save(i);
	if (ret == 0) {
		ret = bump("local");
	}
	k_mutex_unlock(&cfg_mtx);
	pkz_signal(PKZ_F_SETTINGS);
	return ret;
}

int pkz_setting_set_num(const char *key, double v)
{
	struct pkz_val pv = {.type = PKZ_T_NUMBER, .num = v, .i = (int64_t)v};

	return set_local(key, &pv);
}

int pkz_setting_set_bool(const char *key, bool v)
{
	struct pkz_val pv = {.type = PKZ_T_BOOL, .b = v};

	return set_local(key, &pv);
}

int pkz_setting_set_str(const char *key, const char *v)
{
	struct pkz_val pv = {.type = PKZ_T_STRING, .fmt = PKZ_FMT_CBOR, .str = v, .len = strlen(v)};

	return set_local(key, &pv);
}

int pkz_cfg_apply(const struct pkz_val *values, const char *who, char *bad, size_t bad_size)
{
	static struct cfg_val next[CFG_MAX];
	bool changed[CFG_MAX] = {0};
	struct pkz_iter it;
	struct pkz_val v;
	const char *k;
	size_t klen, used = 0;
	int ret, i;

	bad[0] = '\0';
	if (schema() == NULL || pkz_iter_init(&it, values) < 0) {
		return -EINVAL;
	}

	k_mutex_lock(&cfg_mtx, K_FOREVER);
	memcpy(next, vals, sizeof(next));
	while ((ret = pkz_iter_next(&it, &k, &klen, &v)) > 0) {
		i = prop_index(k, klen);
		if (i < 0 || i >= CFG_MAX || !take(i, &v, &next[i])) {
			used += snprintf(&bad[used], bad_size - MIN(used, bad_size), "%s%.*s",
					 used ? "," : "", (int)klen, k);
			used = MIN(used, bad_size - 1);
			continue;
		}
		next[i].set = true;
		changed[i] = true;
	}
	if (ret < 0 || bad[0] != '\0') {
		k_mutex_unlock(&cfg_mtx);
		return -EINVAL;
	}

	memcpy(vals, next, sizeof(vals));
	for (i = 0; i < (int)schema()->n_props && i < CFG_MAX; i++) {
		if (changed[i] && save(i) < 0) {
			LOG_ERR("setting %s not kept", schema()->props[i].name);
		}
	}
	ret = bump(who);
	k_mutex_unlock(&cfg_mtx);

	if (pkz_cfg()->settings_changed != NULL) {
		for (i = 0; i < (int)schema()->n_props && i < CFG_MAX; i++) {
			if (changed[i]) {
				pkz_cfg()->settings_changed(schema()->props[i].name);
			}
		}
	}
	pkz_signal(PKZ_F_SETTINGS);
	return ret;
}

int pkz_cfg_members(struct pkz_writer *w)
{
	struct cfg_val v;

	k_mutex_lock(&cfg_mtx, K_FOREVER);
	pkz_w_int(w, "version", version);
	pkz_w_map_open(w, "values");
	for (size_t i = 0; schema() != NULL && i < schema()->n_props && i < CFG_MAX; i++) {
		const struct pkz_schema_prop *p = &schema()->props[i];

		if (!current(i, &v)) {
			continue;
		}
		switch (p->type) {
		case PKZ_T_STRING:
			pkz_w_str(w, p->name, v.str);
			break;
		case PKZ_T_BOOL:
			pkz_w_bool(w, p->name, v.num != 0.0);
			break;
		case PKZ_T_INT:
			pkz_w_int(w, p->name, (int64_t)v.num);
			break;
		default:
			pkz_w_num(w, p->name, v.num);
			break;
		}
	}
	pkz_w_map_close(w);
	pkz_w_str(w, "by", by);
	k_mutex_unlock(&cfg_mtx);
	return pkz_writer_ok(w) ? 0 : -ENOMEM;
}

int pkz_cfg_encode(struct pkz_writer *w)
{
	pkz_w_map_open(w, NULL);
	pkz_cfg_members(w);
	pkz_w_map_close(w);
	return pkz_writer_ok(w) ? 0 : -ENOMEM;
}
