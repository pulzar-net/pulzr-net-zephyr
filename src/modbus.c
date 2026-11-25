/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The Modbus bridge: the device speaks for the Modbus units on its own buses
 * the way a PulzrOS gateway's pulzr-edge does, as adapter dev-<EUI> on
 * adapter protocol v1. A unit is modbus:<EUI>.<bus>.<unit>; it reports `up`
 * on change past a deadband or on its heartbeat, `state` when it starts or
 * stops answering, and takes settings.set and register.write for the
 * registers its map marks writable. Every message goes through the store, so
 * nothing is lost while the network is away.
 *
 * What to poll is one document, pulzr-edge's config with each unit's register
 * map inline, kept in the settings subsystem (pkz/mb/doc) and replaced with
 * the built-in modbus.config command. One thread owns the buses, so polls and
 * writes never interleave.
 */

#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/logging/log.h>
#include <zephyr/modbus/modbus.h>
#include <zephyr/net/socket.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/byteorder.h>

#include "internal.h"

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

#define ID_MAX     32
#define FIELD_ID_MAX 64
#define MODEL_MAX  72
#define REGS_MAX   125
#define BITS_MAX   2000
#define BACKOFF_CAP_MS 60000

enum dtype { T_U16, T_I16, T_U32, T_I32, T_F32, T_BOOL };
static const char *const dtype_names[] = { "u16", "i16", "u32", "i32", "f32", "bool" };

struct mb_field {
	char id[FIELD_ID_MAX + 1];
	uint8_t function;
	uint8_t type;
	int8_t bit; /* -1: the whole register */
	uint8_t write_fn; /* 0: derived from the type */
	bool word_little;
	bool byte_little;
	bool writable;
	bool has_min;
	bool has_max;
	uint16_t address;
	double scale;
	double offset;
	double deadband;
	double min;
	double max;
	uint32_t poll_ms;
	uint32_t heartbeat_ms;
	/* What was last reported, and when (uptime). */
	bool sent;
	double last;
	int64_t sent_at;
	int64_t due;
};

struct mb_bus {
	char id[ID_MAX + 1];
	bool tcp;
	int iface;
	uint32_t baud;
	enum uart_config_parity parity;
	enum uart_config_stop_bits stop_bits;
	char host[64];
	char port[6];
	int sock;
	uint32_t timeout_ms;
	uint8_t retries;
	uint16_t backoff_ms;
	uint16_t turnaround_ms;
	/* An interface the application runs (pkz_config.modbus_shared). */
	bool shared;
};

struct mb_unit {
	uint8_t bus;
	uint8_t id;
	char model[MODEL_MAX + 1];
	uint16_t first;
	uint16_t n;
	uint16_t max_gap;
	uint16_t offline_after;
	uint16_t failures;
	uint8_t fails;
	int8_t online; /* -1 until the first poll says */
};

struct mb_table {
	struct mb_bus buses[CONFIG_PKZ_MODBUS_BUSES_MAX];
	struct mb_unit units[CONFIG_PKZ_MODBUS_UNITS_MAX];
	struct mb_field fields[CONFIG_PKZ_MODBUS_FIELDS_MAX];
	uint8_t n_buses;
	uint8_t n_units;
	uint16_t n_fields;
};

static struct mb_table tab;
/* The document in force: its format, then its bytes. */
static uint8_t doc[CONFIG_PKZ_MODBUS_CONFIG_MAX + 1];
static size_t doc_len;
static K_MUTEX_DEFINE(doc_mtx);
static atomic_t reload;
static K_SEM_DEFINE(wake, 0, 1);
K_MSGQ_DEFINE(mb_cmds, sizeof(struct pkz_mb_cmd), CONFIG_PKZ_MODBUS_CMD_QUEUE, 4);

/* ------------------------------------------------------------ the document */

static int why(char *buf, size_t size, const char *fmt, ...)
{
	va_list ap;

	if (buf != NULL) {
		va_start(ap, fmt);
		vsnprintf(buf, size, fmt, ap);
		va_end(ap);
	}
	return -EINVAL;
}

/* Members other than these are a mistake in the document, as in pulzr-edge's. */
static int only(const struct pkz_val *obj, const char *const *names, const char **bad,
		size_t *bad_len)
{
	struct pkz_iter it;
	struct pkz_val v;
	const char *k;
	size_t klen;
	int ret;

	if (obj->type != PKZ_T_OBJECT || pkz_iter_init(&it, obj) < 0) {
		*bad = "";
		*bad_len = 0;
		return -EINVAL;
	}
	while ((ret = pkz_iter_next(&it, &k, &klen, &v)) == 1) {
		const char *const *n = names;

		while (*n != NULL && (strlen(*n) != klen || memcmp(*n, k, klen) != 0)) {
			n++;
		}
		if (*n == NULL) {
			*bad = k;
			*bad_len = klen;
			return -EINVAL;
		}
	}
	return ret;
}

/* A number member in [lo, hi], or @p def when it is absent. */
static int num(const struct pkz_val *obj, const char *key, double def, double lo, double hi,
	       double *out)
{
	int ret = pkz_get_num(obj, key, out);

	if (ret == -ENOENT) {
		*out = def;
		return 0;
	}
	if (ret < 0 || !isfinite(*out) || *out < lo || *out > hi) {
		return -EINVAL;
	}
	return 0;
}

static int whole(const struct pkz_val *obj, const char *key, double def, double lo, double hi,
		 double *out)
{
	int ret = num(obj, key, def, lo, hi, out);

	return ret == 0 && *out != floor(*out) ? -EINVAL : ret;
}

/* Bus, unit and model names go into keys and JSON as they are. */
static bool name_ok(const char *s, bool key)
{
	if (*s == '\0') {
		return false;
	}
	for (; *s != '\0'; s++) {
		bool ok = key ? (*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9') || *s == '-'
			      : *s >= 0x20 && *s < 0x7f && *s != '"' && *s != '\\';
		if (!ok) {
			return false;
		}
	}
	return true;
}

static bool field_id_ok(const char *s)
{
	for (const char *p = s; *p != '\0'; p++) {
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
		      (*p >= '0' && *p <= '9') || *p == '_' || *p == '.' || *p == '-')) {
			return false;
		}
	}
	return *s != '\0';
}

static uint8_t width(const struct mb_field *f)
{
	return f->type == T_U32 || f->type == T_I32 || f->type == T_F32 ? 2 : 1;
}

static const char *const field_keys[] = {
	"id", "function", "address", "type", "word_order", "byte_order", "bit", "scale",
	"offset", "unit", "poll_interval", "deadband", "heartbeat", "writable",
	"write_function", "min", "max", NULL,
};

/* One field of a register map, as pulzr-edge's regmap.rs checks it. */
static int parse_field(const struct pkz_val *v, double poll, double heartbeat,
		       struct mb_field *f, char *err, size_t err_size)
{
	char s[8];
	const char *bad;
	size_t bad_len;
	double d;
	bool b;
	int ret;

	memset(f, 0, sizeof(*f));
	if (only(v, field_keys, &bad, &bad_len) < 0) {
		return why(err, err_size, "field: unknown member %.*s", (int)bad_len, bad);
	}
	if (pkz_get_str(v, "id", f->id, sizeof(f->id)) < 0 || !field_id_ok(f->id)) {
		return why(err, err_size, "field id: 1-%d of A-Z a-z 0-9 _ . -", FIELD_ID_MAX);
	}
#define BAD(m) why(err, err_size, "field %s: %s", f->id, m)
	if (whole(v, "function", 0, 1, 4, &d) < 0 || d == 0) {
		return BAD("function must be 1, 2, 3 or 4");
	}
	f->function = d;
	if (whole(v, "address", -1, 0, 65535, &d) < 0 || d < 0) {
		return BAD("address must be 0-65535");
	}
	f->address = d;
	f->type = UINT8_MAX;
	if (pkz_get_str(v, "type", s, sizeof(s)) >= 0) {
		for (size_t i = 0; i < ARRAY_SIZE(dtype_names); i++) {
			if (strcmp(s, dtype_names[i]) == 0) {
				f->type = i;
			}
		}
	}
	if (f->type == UINT8_MAX) {
		return BAD("type must be u16, i16, u32, i32, f32 or bool");
	}
	for (int i = 0; i < 2; i++) {
		const char *key = i == 0 ? "word_order" : "byte_order";
		bool *little = i == 0 ? &f->word_little : &f->byte_little;

		ret = pkz_get_str(v, key, s, sizeof(s));
		if (ret >= 0 && (strcmp(s, "big") == 0 || strcmp(s, "little") == 0)) {
			*little = s[0] == 'l';
		} else if (ret != -ENOENT) {
			return BAD("word_order and byte_order are big or little");
		}
	}
	if (whole(v, "bit", -1, 0, 15, &d) < 0) {
		return BAD("bit must be 0-15");
	}
	f->bit = d;
	if ((f->function <= 2) && f->type != T_BOOL) {
		return BAD("coils and discrete inputs are bool");
	}
	if (f->bit >= 0 && (f->type != T_BOOL || f->function <= 2)) {
		return BAD("bit applies to bool on function 3 or 4");
	}
	if ((uint32_t)f->address + width(f) > 0x10000) {
		return BAD("runs past address 65535");
	}
	if (num(v, "scale", 1, -INFINITY, INFINITY, &f->scale) < 0 || f->scale == 0 ||
	    num(v, "offset", 0, -INFINITY, INFINITY, &f->offset) < 0) {
		return BAD("scale must be non-zero and finite");
	}
	if (num(v, "deadband", 0, 0, INFINITY, &f->deadband) < 0) {
		return BAD("deadband must be >= 0");
	}
	if (num(v, "poll_interval", poll, 0.001, 86400, &d) < 0) {
		return BAD("poll_interval and heartbeat must be positive");
	}
	f->poll_ms = d * 1000;
	if (num(v, "heartbeat", heartbeat, 0.001, 86400 * 30, &d) < 0) {
		return BAD("poll_interval and heartbeat must be positive");
	}
	f->heartbeat_ms = d * 1000;
	ret = pkz_get_bool(v, "writable", &b);
	if (ret == -EINVAL) {
		return BAD("writable is true or false");
	}
	f->writable = ret == 0 && b;
	if (whole(v, "write_function", 0, 5, 16, &d) < 0) {
		return BAD("write_function must be 5, 6, 15 or 16");
	}
	f->write_fn = d;
	if (f->writable) {
		if (f->function != 1 && f->function != 3) {
			return BAD("only coils (1) and holding registers (3) are writable");
		}
		if (f->bit >= 0) {
			return BAD("a single bit of a register is not writable");
		}
		if (f->write_fn != 0 &&
		    !(f->function == 1 && (f->write_fn == 5 || f->write_fn == 15)) &&
		    !(f->function == 3 && f->write_fn == 6 && width(f) == 1) &&
		    !(f->function == 3 && f->write_fn == 16)) {
			return BAD("write_function does not fit the field");
		}
	} else if (f->write_fn != 0) {
		return BAD("write_function on a field that is not writable");
	}
	f->has_min = pkz_get_num(v, "min", &f->min) == 0;
	f->has_max = pkz_get_num(v, "max", &f->max) == 0;
	if (f->has_min && f->has_max && f->min > f->max) {
		return BAD("min above max");
	}
#undef BAD
	return 0;
}

static const char *const map_keys[] = {
	"schema", "model", "poll_interval", "heartbeat", "max_gap", "fields", NULL,
};
static const char *const unit_keys[] = { "id", "offline_after", "map", NULL };
static const char *const bus_keys[] = {
	"id", "kind", "serial", "baud", "parity", "data_bits", "stop_bits", "address",
	"timeout_ms", "retries", "backoff_ms", "turnaround_ms", "units", NULL,
};

static int parse_unit(struct mb_table *t, uint8_t bus, const struct pkz_val *v, char *err,
		      size_t err_size)
{
	struct mb_unit u = { .bus = bus, .online = -1, .first = t->n_fields };
	struct pkz_val map, fields, fv;
	struct pkz_iter it;
	const char *bad, *k;
	size_t bad_len, klen;
	double d, poll, heartbeat;
	int ret;

	if (only(v, unit_keys, &bad, &bad_len) < 0) {
		return why(err, err_size, "unit: unknown member %.*s", (int)bad_len, bad);
	}
	if (whole(v, "id", 0, 1, 247, &d) < 0 || d == 0) {
		return why(err, err_size, "unit id must be 1-247");
	}
	u.id = d;
	for (int i = 0; i < t->n_units; i++) {
		if (t->units[i].bus == bus && t->units[i].id == u.id) {
			return why(err, err_size, "unit %u twice on %s", u.id, t->buses[bus].id);
		}
	}
	if (whole(v, "offline_after", 3, 1, 1000, &d) < 0) {
		return why(err, err_size, "unit %u: offline_after must be 1-1000", u.id);
	}
	u.offline_after = d;
	if (pkz_obj_get(v, "map", &map) < 0 || map.type != PKZ_T_OBJECT ||
	    only(&map, map_keys, &bad, &bad_len) < 0) {
		return why(err, err_size, "unit %u: map is a register map", u.id);
	}
	if (whole(&map, "schema", 0, 0, 0, &d) < 0) {
		return why(err, err_size, "unit %u: unsupported register map schema", u.id);
	}
	if (pkz_get_str(&map, "model", u.model, sizeof(u.model)) < 0 || !name_ok(u.model, false)) {
		return why(err, err_size, "unit %u: model must be 1-%d characters", u.id,
			   MODEL_MAX);
	}
	if (num(&map, "poll_interval", 10, 0.001, 86400, &poll) < 0 ||
	    num(&map, "heartbeat", 300, 0.001, 86400 * 30, &heartbeat) < 0) {
		return why(err, err_size, "unit %u: poll_interval and heartbeat must be positive",
			   u.id);
	}
	if (whole(&map, "max_gap", 4, 0, 125, &d) < 0) {
		return why(err, err_size, "unit %u: max_gap must be 0-125", u.id);
	}
	u.max_gap = d;
	if (pkz_obj_get(&map, "fields", &fields) < 0 || fields.type != PKZ_T_ARRAY ||
	    pkz_iter_init(&it, &fields) < 0) {
		return why(err, err_size, "unit %u: no fields", u.id);
	}
	while ((ret = pkz_iter_next(&it, &k, &klen, &fv)) == 1) {
		struct mb_field f;

		if (t->n_fields >= ARRAY_SIZE(t->fields)) {
			return why(err, err_size, "more than %d fields (CONFIG_PKZ_MODBUS_FIELDS_MAX)",
				   CONFIG_PKZ_MODBUS_FIELDS_MAX);
		}
		ret = parse_field(&fv, poll, heartbeat, &f, err, err_size);
		if (ret < 0) {
			return ret;
		}
		for (int i = u.first; i < t->n_fields; i++) {
			if (strcmp(t->fields[i].id, f.id) == 0) {
				return why(err, err_size, "unit %u: duplicate field id %s", u.id,
					   f.id);
			}
		}
		t->fields[t->n_fields++] = f;
	}
	if (ret < 0) {
		return why(err, err_size, "unit %u: malformed fields", u.id);
	}
	u.n = t->n_fields - u.first;
	if (u.n == 0) {
		return why(err, err_size, "unit %u: no fields", u.id);
	}
	if (t->n_units >= ARRAY_SIZE(t->units)) {
		return why(err, err_size, "more than %d units (CONFIG_PKZ_MODBUS_UNITS_MAX)",
			   CONFIG_PKZ_MODBUS_UNITS_MAX);
	}
	t->units[t->n_units++] = u;
	return 0;
}

static int parse_bus(struct mb_table *t, const struct pkz_val *v, char *err, size_t err_size)
{
	struct mb_bus *b = &t->buses[t->n_buses];
	struct pkz_val units, uv;
	struct pkz_iter it;
	char kind[4] = "rtu", s[8];
	const char *bad, *k;
	size_t bad_len, klen;
	double d;
	int ret;

	if (t->n_buses >= ARRAY_SIZE(t->buses)) {
		return why(err, err_size, "more than %d buses (CONFIG_PKZ_MODBUS_BUSES_MAX)",
			   CONFIG_PKZ_MODBUS_BUSES_MAX);
	}
	memset(b, 0, sizeof(*b));
	b->sock = -1;
	if (only(v, bus_keys, &bad, &bad_len) < 0) {
		return why(err, err_size, "bus: unknown member %.*s", (int)bad_len, bad);
	}
	if (pkz_get_str(v, "id", b->id, sizeof(b->id)) < 0 || !name_ok(b->id, true)) {
		return why(err, err_size, "bus id: 1-%d of a-z 0-9 -", ID_MAX);
	}
	for (int i = 0; i < t->n_buses; i++) {
		if (strcmp(t->buses[i].id, b->id) == 0) {
			return why(err, err_size, "bus %s twice", b->id);
		}
	}
#define BAD(m) why(err, err_size, "bus %s: %s", b->id, m)
	ret = pkz_get_str(v, "kind", kind, sizeof(kind));
	if ((ret < 0 && ret != -ENOENT) || (strcmp(kind, "rtu") != 0 && strcmp(kind, "tcp") != 0)) {
		return BAD("kind is rtu or tcp");
	}
	b->tcp = kind[0] == 't';
	if (b->tcp) {
		char addr[sizeof(b->host) + sizeof(b->port)];
		char *colon;
		int raw = 0;

		if (!IS_ENABLED(CONFIG_PKZ_MODBUS_TCP)) {
			return BAD("Modbus TCP is not built in (CONFIG_PKZ_MODBUS_TCP)");
		}
		if (pkz_get_str(v, "address", addr, sizeof(addr)) < 0 ||
		    (colon = strrchr(addr, ':')) == NULL || colon == addr ||
		    colon - addr >= sizeof(b->host) || strlen(colon + 1) >= sizeof(b->port)) {
			return BAD("address is host:port");
		}
		*colon = '\0';
		strcpy(b->host, addr);
		strcpy(b->port, colon + 1);
		for (int i = 0; i < t->n_buses; i++) {
			raw += t->buses[i].tcp;
		}
		snprintf(s, sizeof(s), "RAW_%d", raw);
		b->iface = modbus_iface_get_by_name(s);
		if (b->iface < 0) {
			return BAD("no Modbus raw interface left (CONFIG_MODBUS_NUMOF_RAW_ADU)");
		}
	} else {
		char serial[ID_MAX + 1];

		if (pkz_get_str(v, "serial", serial, sizeof(serial)) < 0 ||
		    (b->iface = modbus_iface_get_by_name(serial)) < 0 ||
		    strncmp(serial, "RAW_", 4) == 0) {
			return BAD("serial names a zephyr,modbus-serial node");
		}
		for (const char *const *n = pkz_cfg()->modbus_shared; n != NULL && *n != NULL;
		     n++) {
			b->shared = b->shared || strcmp(*n, serial) == 0;
		}
		if (whole(v, "baud", 9600, 300, 4000000, &d) < 0) {
			return BAD("baud");
		}
		b->baud = d;
		b->parity = UART_CFG_PARITY_NONE;
		ret = pkz_get_str(v, "parity", s, sizeof(s));
		if (ret >= 0 && strcmp(s, "even") == 0) {
			b->parity = UART_CFG_PARITY_EVEN;
		} else if (ret >= 0 && strcmp(s, "odd") == 0) {
			b->parity = UART_CFG_PARITY_ODD;
		} else if (ret != -ENOENT && !(ret >= 0 && strcmp(s, "none") == 0)) {
			return BAD("parity is none, even or odd");
		}
		/* RTU is 8 data bits; 1 or 2 stop bits need MODBUS_NONCOMPLIANT_SERIAL_MODE. */
		if (whole(v, "data_bits", 8, 8, 8, &d) < 0) {
			return BAD("data_bits is 8");
		}
		if (whole(v, "stop_bits", 1, 1, 2, &d) < 0) {
			return BAD("stop_bits is 1 or 2");
		}
		b->stop_bits = d == 2 ? UART_CFG_STOP_BITS_2 : UART_CFG_STOP_BITS_1;
	}
	for (int i = 0; i < t->n_buses; i++) {
		if (t->buses[i].iface == b->iface) {
			return BAD("its interface is another bus's");
		}
	}
	if (whole(v, "timeout_ms", 1000, 10, 60000, &d) < 0) {
		return BAD("timeout_ms must be 10-60000");
	}
	b->timeout_ms = d;
	if (whole(v, "retries", 2, 0, 10, &d) < 0) {
		return BAD("retries must be 0-10");
	}
	b->retries = d;
	if (whole(v, "backoff_ms", 200, 0, 10000, &d) < 0) {
		return BAD("backoff_ms must be 0-10000");
	}
	b->backoff_ms = d;
	if (whole(v, "turnaround_ms", 0, 0, 1000, &d) < 0) {
		return BAD("turnaround_ms must be 0-1000");
	}
	b->turnaround_ms = d;
	if (pkz_obj_get(v, "units", &units) < 0 || units.type != PKZ_T_ARRAY ||
	    pkz_iter_init(&it, &units) < 0) {
		return BAD("units is an array");
	}
#undef BAD
	t->n_buses++;
	while ((ret = pkz_iter_next(&it, &k, &klen, &uv)) == 1) {
		ret = parse_unit(t, t->n_buses - 1, &uv, err, err_size);
		if (ret < 0) {
			return ret;
		}
	}
	return ret < 0 ? why(err, err_size, "bus %s: malformed units", b->id) : 0;
}

/* The whole document into @p t; on failure @p t is partly filled. */
static int parse(const struct pkz_val *cfg, struct mb_table *t, char *err, size_t err_size)
{
	static const char *const keys[] = { "buses", NULL };
	struct pkz_val buses, bv;
	struct pkz_iter it;
	const char *k;
	size_t klen;
	int ret;

	memset(t, 0, sizeof(*t));
	if (only(cfg, keys, &k, &klen) < 0) {
		return why(err, err_size, "unknown member %.*s", (int)klen, k);
	}
	if (pkz_obj_get(cfg, "buses", &buses) < 0 || buses.type != PKZ_T_ARRAY ||
	    pkz_iter_init(&it, &buses) < 0) {
		return why(err, err_size, "buses is an array");
	}
	while ((ret = pkz_iter_next(&it, &k, &klen, &bv)) == 1) {
		ret = parse_bus(t, &bv, err, err_size);
		if (ret < 0) {
			return ret;
		}
	}
	return ret < 0 ? why(err, err_size, "malformed buses") : 0;
}

/* ------------------------------------------------------------ the buses */

#if defined(CONFIG_PKZ_MODBUS_TCP)
static int sock_io(int sock, void *buf, size_t len, bool tx)
{
	uint8_t *p = buf;

	while (len > 0) {
		ssize_t n = tx ? zsock_send(sock, p, len, 0) : zsock_recv(sock, p, len, 0);

		if (n <= 0) {
			return -EIO;
		}
		p += n;
		len -= n;
	}
	return 0;
}

static void tcp_close(struct mb_bus *b)
{
	if (b->sock >= 0) {
		zsock_close(b->sock);
		b->sock = -1;
	}
}

static int tcp_open(struct mb_bus *b)
{
	struct zsock_addrinfo hints = { .ai_socktype = NET_SOCK_STREAM };
	struct zsock_addrinfo *res;
	struct zsock_timeval tv = {
		.tv_sec = b->timeout_ms / 1000,
		.tv_usec = (b->timeout_ms % 1000) * 1000,
	};
	int ret;

	if (zsock_getaddrinfo(b->host, b->port, &hints, &res) != 0) {
		return -EHOSTUNREACH;
	}
	b->sock = zsock_socket(res->ai_family, res->ai_socktype, res->ai_protocol);
	if (b->sock < 0) {
		zsock_freeaddrinfo(res);
		return -errno;
	}
	(void)zsock_setsockopt(b->sock, ZSOCK_SOL_SOCKET, ZSOCK_SO_RCVTIMEO, &tv, sizeof(tv));
	(void)zsock_setsockopt(b->sock, ZSOCK_SOL_SOCKET, ZSOCK_SO_SNDTIMEO, &tv, sizeof(tv));
	ret = zsock_connect(b->sock, res->ai_addr, res->ai_addrlen);
	zsock_freeaddrinfo(res);
	if (ret < 0) {
		tcp_close(b);
		return -ECONNREFUSED;
	}
	return 0;
}

/*
 * Modbus TCP is Zephyr's raw ADU interface with the MBAP header on a socket:
 * the client hands over each request here and waits for the answer this
 * submits. Called on the bridge thread, inside the client's request.
 */
static int tcp_tx(const int iface, const struct modbus_adu *adu, void *user)
{
	struct mb_bus *b = user;
	static struct modbus_adu rx;
	uint8_t hdr[8];

	if (b->sock < 0 && tcp_open(b) < 0) {
		return -EIO;
	}
	modbus_raw_put_header(adu, hdr);
	if (sock_io(b->sock, hdr, sizeof(hdr), true) < 0 ||
	    sock_io(b->sock, (void *)adu->data, adu->length, true) < 0 ||
	    sock_io(b->sock, hdr, sizeof(hdr), false) < 0) {
		goto fail;
	}
	modbus_raw_get_header(&rx, hdr);
	if (rx.length > sizeof(rx.data) || sock_io(b->sock, rx.data, rx.length, false) < 0) {
		goto fail;
	}
	/* Zephyr's raw ADU check wants two data bytes; an exception answer has one. */
	if (rx.fc & 0x80) {
		rx.length = MAX(rx.length, 2);
	}
	return modbus_raw_submit_rx(iface, &rx);
fail:
	/* Out of step or gone: the next request opens a new connection. */
	tcp_close(b);
	return -EIO;
}
#endif

static int bus_open(struct mb_bus *b)
{
	struct modbus_iface_param p = {
		.rx_timeout = b->timeout_ms * 1000,
	};

	if (b->shared) {
		return 0;
	}
#if defined(CONFIG_PKZ_MODBUS_TCP)
	if (b->tcp) {
		p.mode = MODBUS_MODE_RAW;
		p.rawcb.raw_tx_cb = tcp_tx;
		p.rawcb.user_data = b;
		return modbus_init_client(b->iface, p);
	}
#endif
	p.mode = MODBUS_MODE_RTU;
	p.serial.baud = b->baud;
	p.serial.parity = b->parity;
	p.serial.stop_bits = b->stop_bits;
	return modbus_init_client(b->iface, p);
}

static void bus_close(struct mb_bus *b)
{
#if defined(CONFIG_PKZ_MODBUS_TCP)
	if (b->tcp) {
		tcp_close(b);
	}
#endif
	if (!b->shared) {
		(void)modbus_disable(b->iface);
	}
}

struct req {
	uint8_t fc;
	uint16_t addr;
	uint16_t count;
	uint16_t *regs;
	uint8_t *bits;
};

/*
 * One request with retries. 0 answered, > 0 the device's exception (it is
 * there and said no, so no retry), < 0 no answer.
 */
static int request(struct mb_bus *b, uint8_t unit, const struct req *r)
{
	int ret = -EIO;

	for (int attempt = 0; attempt <= b->retries; attempt++) {
		if (attempt > 0) {
			k_msleep(b->backoff_ms << MIN(attempt - 1, 4));
		}
		switch (r->fc) {
		case 1:
			ret = modbus_read_coils(b->iface, unit, r->addr, r->bits, r->count);
			break;
		case 2:
			ret = modbus_read_dinputs(b->iface, unit, r->addr, r->bits, r->count);
			break;
		case 3:
			ret = modbus_read_holding_regs(b->iface, unit, r->addr, r->regs, r->count);
			break;
		case 4:
			ret = modbus_read_input_regs(b->iface, unit, r->addr, r->regs, r->count);
			break;
		case 5:
			ret = modbus_write_coil(b->iface, unit, r->addr, r->bits[0] != 0);
			break;
		case 6:
			ret = modbus_write_holding_reg(b->iface, unit, r->addr, r->regs[0]);
			break;
		case 15:
			ret = modbus_write_coils(b->iface, unit, r->addr, r->bits, r->count);
			break;
		default:
			ret = modbus_write_holding_regs(b->iface, unit, r->addr, r->regs, r->count);
			break;
		}
		if (b->turnaround_ms > 0) {
			k_msleep(b->turnaround_ms);
		}
		if (ret >= 0) {
			return ret;
		}
		LOG_DBG("bus %s unit %u fc %u: %d (attempt %d)", b->id, unit, r->fc, ret, attempt);
	}
	return ret;
}

/* ------------------------------------------------------------ values */

static uint16_t fix_byte(const struct mb_field *f, uint16_t w)
{
	return f->byte_little ? BSWAP_16(w) : w;
}

static uint32_t to_u32(const struct mb_field *f, const uint16_t *w)
{
	uint16_t a = fix_byte(f, w[0]), b = fix_byte(f, w[1]);

	return f->word_little ? ((uint32_t)b << 16) | a : ((uint32_t)a << 16) | b;
}

static void from_u32(const struct mb_field *f, uint32_t v, uint16_t *w)
{
	uint16_t hi = v >> 16, lo = v;

	w[0] = fix_byte(f, f->word_little ? lo : hi);
	w[1] = fix_byte(f, f->word_little ? hi : lo);
}

/* The engineering value of a field from its words (bits as 0 or 1). */
static int decode(const struct mb_field *f, const uint16_t *w, double *out)
{
	union {
		uint32_t u;
		float f;
	} fl;
	double raw;

	switch (f->type) {
	case T_BOOL:
		*out = f->bit >= 0 ? (fix_byte(f, w[0]) >> f->bit) & 1 : fix_byte(f, w[0]) != 0;
		return 0;
	case T_U16:
		raw = fix_byte(f, w[0]);
		break;
	case T_I16:
		raw = (int16_t)fix_byte(f, w[0]);
		break;
	case T_U32:
		raw = to_u32(f, w);
		break;
	case T_I32:
		raw = (int32_t)to_u32(f, w);
		break;
	default:
		fl.u = to_u32(f, w);
		if (!isfinite(fl.f)) {
			return -EINVAL;
		}
		raw = fl.f;
		break;
	}
	*out = raw * f->scale + f->offset;
	return 0;
}

static bool int_in(double raw, double lo, double hi, double *out)
{
	*out = round(raw);
	return *out >= lo && *out <= hi;
}

/* A write's request from a value, as pulzr-edge's codec encodes it. */
static int encode(const struct mb_field *f, const struct pkz_val *v, struct req *r, char *err,
		  size_t err_size)
{
	union {
		uint32_t u;
		float f;
	} fl;
	double x, raw;

	r->addr = f->address;
	if (f->type == T_BOOL) {
		bool on;

		if (v->type == PKZ_T_BOOL) {
			on = v->b;
		} else if ((v->type == PKZ_T_INT || v->type == PKZ_T_NUMBER) &&
			   (v->num == 0 || v->num == 1)) {
			on = v->num == 1;
		} else {
			return why(err, err_size, "%s: expected true or false", f->id);
		}
		if (f->function == 1) {
			r->bits[0] = on;
			r->count = 1;
			r->fc = f->write_fn ? f->write_fn : 5;
		} else {
			r->regs[0] = fix_byte(f, on);
			r->count = 1;
			r->fc = f->write_fn ? f->write_fn : 6;
		}
		return 0;
	}
	if ((v->type != PKZ_T_INT && v->type != PKZ_T_NUMBER) || !isfinite(v->num)) {
		return why(err, err_size, "%s: expected a number", f->id);
	}
	x = v->num;
	if ((f->has_min && x < f->min) || (f->has_max && x > f->max)) {
		return why(err, err_size, "%s: %g is outside the allowed range", f->id, x);
	}
	raw = (x - f->offset) / f->scale;
	r->count = width(f);
	switch (f->type) {
	case T_U16:
	case T_I16:
		if (!int_in(raw, f->type == T_U16 ? 0 : -32768, f->type == T_U16 ? 65535 : 32767,
			    &raw)) {
			goto range;
		}
		r->regs[0] = fix_byte(f, (uint16_t)(int32_t)raw);
		break;
	case T_U32:
	case T_I32:
		if (!int_in(raw, f->type == T_U32 ? 0 : -2147483648.0,
			    f->type == T_U32 ? 4294967295.0 : 2147483647.0, &raw)) {
			goto range;
		}
		from_u32(f, f->type == T_U32 ? (uint32_t)raw : (uint32_t)(int32_t)raw, r->regs);
		break;
	default:
		fl.f = raw;
		if (!isfinite(fl.f)) {
			goto range;
		}
		from_u32(f, fl.u, r->regs);
		break;
	}
	r->fc = f->write_fn ? f->write_fn : (r->count == 1 ? 6 : 16);
	return 0;
range:
	return why(err, err_size, "%s: %g does not fit %s", f->id, x, dtype_names[f->type]);
}

/* ------------------------------------------------------------ messages */

/* Bodies are built here, then stored with their topic; only this thread writes. */
static char body[CONFIG_PKZ_MSG_BUF_SIZE - 128];
static size_t body_len;
static bool body_ok;

static void put(const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintk(&body[body_len], sizeof(body) - body_len, fmt, ap);
	va_end(ap);
	if (n < 0 || n >= sizeof(body) - body_len) {
		body_ok = false;
		return;
	}
	body_len += n;
}

/* A JSON string; text from a command (a field it named) may hold anything. */
static void put_str(const char *s, size_t max)
{
	put("\"");
	for (size_t i = 0; s[i] != '\0' && i < max; i++) {
		unsigned char c = s[i];

		if (c == '"' || c == '\\') {
			put("\\%c", c);
		} else if (c < 0x20) {
			put("\\u%04x", c);
		} else {
			put("%c", c);
		}
	}
	put("\"");
}

static void put_num(double v)
{
	if (v == floor(v) && fabs(v) < 1e15) {
		put("%lld", (long long)v);
	} else {
		put("%.10g", v);
	}
}

static void put_value(const struct mb_field *f, double v)
{
	if (f->type == T_BOOL) {
		put(v != 0 ? "true" : "false");
	} else {
		put_num(v);
	}
}

static void put_ts(int64_t ms)
{
	put("%lld.%03d", (long long)(ms / 1000), (int)(ms % 1000));
}

static void body_start(void)
{
	body_len = 0;
	body_ok = true;
}

struct rec {
	const char *tail;
	bool seq;
};

static int enc_rec(const void *ctx, uint32_t seq, uint8_t *buf, size_t size, size_t *len)
{
	const struct rec *r = ctx;
	size_t n = strlen(r->tail) + 1;

	if (n + 32 + body_len > size) {
		return -ENOMEM;
	}
	/* The topic's tail, a NUL, then the message. */
	memcpy(buf, r->tail, n);
	n += snprintk((char *)buf + n, size - n, "{\"v\":1,");
	if (r->seq) {
		n += snprintk((char *)buf + n, size - n, "\"seq\":%u,", seq);
	}
	memcpy(buf + n, body, body_len);
	*len = n + body_len;
	return 0;
}

/* Store the body as pulzr/a/dev-<eui>/d/<key>/<kind>; up and event get a seq. */
static void emit(const char *key, const char *kind)
{
	char tail[96];
	struct rec r = { .tail = tail, .seq = strcmp(kind, "up") == 0 };

	snprintk(tail, sizeof(tail), "%s/%s", key, kind);
	if (!body_ok) {
		LOG_ERR("%s too large, dropped", tail);
		return;
	}
	if (pkz_store_put(PKZ_REC_ADAPTER, enc_rec, &r) < 0) {
		LOG_ERR("%s not stored", tail);
	}
}

static void unit_key(const struct mb_unit *u, char *key, size_t size)
{
	snprintk(key, size, "modbus:%s.%s.%u", pkz_creds.eui, tab.buses[u->bus].id, u->id);
}

static void emit_state(const struct mb_unit *u, bool online, int64_t wall)
{
	char key[64];

	unit_key(u, key, sizeof(key));
	body_start();
	put("\"online\":%s,", online ? "true" : "false");
	if (online) {
		put("\"last_heard\":");
		put_ts(wall);
		put(",");
	}
	put("\"package\":\"%s\"}", u->model);
	emit(key, "state");
}

static void emit_res(const char *key, const char *id, const char *status, const char *reason,
		     const char *detail)
{
	body_start();
	put("\"id\":\"%s\",\"status\":\"%s\"", id, status);
	if (reason != NULL) {
		put(",\"reason\":\"%s\"", reason);
	}
	if (detail != NULL && detail[0] != '\0') {
		put(",\"detail\":");
		put_str(detail, 400);
	}
	put("}");
	emit(key, "cmd/res");
}

/* ------------------------------------------------------------ polling */

static int64_t backoff(uint32_t interval, uint8_t fails)
{
	return CLAMP((int64_t)interval << MIN(fails, 6), interval,
		     MAX((int64_t)interval, BACKOFF_CAP_MS));
}

static bool report_due(const struct mb_field *f, double v, int64_t now)
{
	if (!f->sent || now - f->sent_at >= f->heartbeat_ms) {
		return true;
	}
	if (f->type != T_BOOL && f->deadband > 0) {
		return fabs(v - f->last) > f->deadband;
	}
	return v != f->last;
}

/* Poll a unit's due fields, adjacent ones in one request, and report. */
static void poll_unit(struct mb_unit *u, int64_t now)
{
	static uint16_t regs[REGS_MAX];
	static uint8_t bits[BITS_MAX / 8];
	struct mb_bus *b = &tab.buses[u->bus];
	struct mb_field *fs = &tab.fields[u->first];
	uint16_t order[CONFIG_PKZ_MODBUS_FIELDS_MAX];
	bool report[CONFIG_PKZ_MODBUS_FIELDS_MAX] = { false };
	struct req link = { 0 };
	int64_t latency = 0;
	bool heard = false, failed = false;
	size_t n = 0, values = 0;
	int64_t wall = pkz_now_ms();
	char key[64];

	unit_key(u, key, sizeof(key));
	/* The due fields by function and address, so neighbours share a request. */
	for (uint16_t i = 0; i < u->n; i++) {
		if (fs[i].due <= now) {
			size_t j = n++;

			while (j > 0 && (fs[order[j - 1]].function > fs[i].function ||
					 (fs[order[j - 1]].function == fs[i].function &&
					  fs[order[j - 1]].address > fs[i].address))) {
				order[j] = order[j - 1];
				j--;
			}
			order[j] = i;
		}
	}

	for (size_t start = 0; start < n;) {
		const struct mb_field *first = &fs[order[start]];
		uint8_t fc = first->function;
		uint32_t lo = first->address, hi = lo + width(first);
		uint32_t limit = fc <= 2 ? BITS_MAX : REGS_MAX;
		size_t end = start + 1;
		struct req r = { .fc = fc, .addr = lo, .regs = regs, .bits = bits };
		int64_t t0;
		int ret;

		while (end < n) {
			const struct mb_field *f = &fs[order[end]];
			uint32_t f_end = MAX(hi, (uint32_t)f->address + width(f));

			if (f->function != fc || f->address > hi + u->max_gap || f_end - lo > limit) {
				break;
			}
			hi = f_end;
			end++;
		}
		r.count = hi - lo;
		t0 = k_uptime_get();
		ret = request(b, u->id, &r);
		if (ret < 0) {
			LOG_WRN("%s: fc %u at %u x %u: %d", key, fc, r.addr, r.count, ret);
			failed = true;
			break;
		}
		heard = true;
		if (ret > 0) {
			LOG_WRN("%s: exception %d for fc %u at %u", key, ret, fc, r.addr);
		}
		for (size_t k = start; k < end && ret == 0; k++) {
			struct mb_field *f = &fs[order[k]];
			uint16_t off = f->address - lo;
			uint16_t w[2];
			double v;

			for (int x = 0; x < width(f); x++) {
				w[x] = fc <= 2 ? (bits[(off + x) / 8] >> ((off + x) % 8)) & 1
					       : regs[off + x];
			}
			if (decode(f, w, &v) < 0) {
				LOG_WRN("%s: %s is not a finite number", key, f->id);
				continue;
			}
			if (report_due(f, v, now)) {
				f->sent = true;
				f->last = v;
				f->sent_at = now;
				report[order[k]] = true;
				if (values++ == 0) {
					/* link.modbus: the first request that brought a value. */
					link = r;
					latency = k_uptime_get() - t0;
				}
			}
		}
		start = end;
	}

	if (failed || !heard) {
		u->failures++;
		u->fails = MIN(u->fails + 1, 30);
	} else {
		u->failures = 0;
		u->fails = 0;
	}
	for (size_t i = 0; i < n; i++) {
		struct mb_field *f = &fs[order[i]];

		f->due = MAX(f->due + backoff(f->poll_ms, u->fails), now);
	}

	/* The state first: the platform hears the unit is there, then what it says. */
	if (!failed && heard && u->online != 1) {
		u->online = 1;
		emit_state(u, true, wall);
	} else if ((failed || !heard) && u->failures >= u->offline_after && u->online != 0) {
		u->online = 0;
		emit_state(u, false, wall);
	}
	if (values == 0) {
		return;
	}
	body_start();
	put("\"r\":[{\"ts\":");
	put_ts(wall);
	put(",\"v\":{");
	values = 0;
	for (uint16_t i = 0; i < u->n; i++) {
		if (report[i]) {
			put("%s\"%s\":", values++ ? "," : "", fs[i].id);
			put_value(&fs[i], fs[i].last);
		}
	}
	/*
	 * No rx: pulzr-edge's names its gateway (gw:<EUI>), and adapter-ingest
	 * turns every gw: hop into a gatewayId. This device is no gateway.
	 */
	put("}}],\"link\":{\"modbus\":{\"function\":%u,\"address\":%u,"
	    "\"count\":%u,\"latency_ms\":%lld}}}",
	    link.fc, link.addr, link.count, (long long)latency);
	emit(key, "up");
}

static void apply(void)
{
	static char err[128];
	struct pkz_val v;
	int64_t now = k_uptime_get();

	for (int i = 0; i < tab.n_buses; i++) {
		bus_close(&tab.buses[i]);
	}
	memset(&tab, 0, sizeof(tab));
	k_mutex_lock(&doc_mtx, K_FOREVER);
	if (doc_len > 1) {
		if (pkz_val_doc(&v, doc[0], &doc[1], doc_len - 1) < 0 ||
		    parse(&v, &tab, err, sizeof(err)) < 0) {
			LOG_ERR("modbus config: %s", err);
			memset(&tab, 0, sizeof(tab));
		}
	}
	k_mutex_unlock(&doc_mtx);
	for (int i = 0; i < tab.n_buses; i++) {
		int ret = bus_open(&tab.buses[i]);

		if (ret < 0) {
			LOG_ERR("bus %s: %d", tab.buses[i].id, ret);
		}
	}
	for (int i = 0; i < tab.n_fields; i++) {
		tab.fields[i].due = now;
	}
	LOG_INF("modbus: %u buses, %u units, %u fields", tab.n_buses, tab.n_units, tab.n_fields);
}

int64_t pkz_mb_poll(int64_t now)
{
	int64_t next = INT64_MAX;

	if (atomic_cas(&reload, 1, 0)) {
		apply();
	}
	/* Readings are dated, and keys name the device. */
	if (!pkz_time_ok() || !pkz_creds.enrolled) {
		return now + 1000;
	}
	for (int i = 0; i < tab.n_units; i++) {
		struct mb_unit *u = &tab.units[i];
		bool due = false;

		for (int j = 0; j < u->n; j++) {
			due = due || tab.fields[u->first + j].due <= now;
		}
		if (due) {
			int64_t t0 = k_uptime_get();

			poll_unit(u, now);
			now += k_uptime_get() - t0;
		}
		for (int j = 0; j < u->n; j++) {
			next = MIN(next, tab.fields[u->first + j].due);
		}
	}
	return next;
}

/* ------------------------------------------------------------ the application's own units */

/*
 * Units the application polls itself (pkz_modbus_own): reported as state with
 * host_polled, for Pulzr to list under the device, never to add. The
 * application says how each read went (pkz_modbus_heard), from its thread; the
 * bridge's thread reports, as it owns the message buffer.
 */
#define OWN_TEXT 32
#define OWN_OFFLINE_AFTER 3
#define OWN_EVERY_MS (10 * 60 * 1000)

struct mb_own {
	char iface[24];
	char name[OWN_TEXT + 1];
	char model[OWN_TEXT + 1];
	uint8_t unit;
	uint8_t misses;
	int8_t online; /* -1 until the application says */
	int8_t said;   /* what was reported last; -2 nothing yet */
	int64_t heard; /* wall ms of its last answer; 0 none */
	int64_t said_at;
};

static struct mb_own own[CONFIG_PKZ_MODBUS_OWN_MAX], own_prev[CONFIG_PKZ_MODBUS_OWN_MAX];
static uint8_t n_own;
static K_MUTEX_DEFINE(own_mtx);

static struct mb_own *own_find(struct mb_own *list, int n, const char *iface, uint8_t unit)
{
	for (int i = 0; i < n; i++) {
		if (list[i].unit == unit && strcmp(list[i].iface, iface) == 0) {
			return &list[i];
		}
	}
	return NULL;
}

/* The bus a key names for @p unit on an RTU interface: the configured bus on it,
 * else the interface's name; NULL when that is no bus id. *polled: the
 * configuration polls the unit there. */
static const char *iface_bus(const char *name, uint8_t unit, bool *polled)
{
	const char *bus = name;
	int iface = modbus_iface_get_by_name(name);

	*polled = false;
	for (int i = 0; i < tab.n_buses; i++) {
		if (!tab.buses[i].tcp && tab.buses[i].iface == iface) {
			bus = tab.buses[i].id;
			for (int j = 0; j < tab.n_units; j++) {
				*polled = *polled || (tab.units[j].bus == i && tab.units[j].id == unit);
			}
		}
	}
	/* A bus in a key is a-z, 0-9 and -: an interface's name usually is. */
	for (const char *c = bus; *c != '\0'; c++) {
		if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '-')) {
			LOG_WRN("modbus: %s is no bus id for a key; unit %u not reported", bus, unit);
			return NULL;
		}
	}
	return bus;
}

int pkz_modbus_own(const struct pkz_modbus_own *units, size_t n)
{
	if (n > ARRAY_SIZE(own) || (n > 0 && units == NULL)) {
		return -EINVAL;
	}
	for (size_t i = 0; i < n; i++) {
		if (units[i].iface == NULL || strlen(units[i].iface) >= sizeof(own[0].iface) ||
		    units[i].unit < 1 || units[i].unit > 247 || units[i].name == NULL) {
			return -EINVAL;
		}
	}
	k_mutex_lock(&own_mtx, K_FOREVER);
	memcpy(own_prev, own, sizeof(own));
	for (size_t i = 0; i < n; i++) {
		struct mb_own *was = own_find(own_prev, n_own, units[i].iface, units[i].unit);
		struct mb_own *e = &own[i];

		/* A unit declared again keeps what it was last heard as. */
		if (was != NULL) {
			*e = *was;
		} else {
			memset(e, 0, sizeof(*e));
			e->online = -1;
			strcpy(e->iface, units[i].iface);
			e->unit = units[i].unit;
		}
		strncpy(e->name, units[i].name, OWN_TEXT);
		e->name[OWN_TEXT] = '\0';
		strncpy(e->model, units[i].model != NULL ? units[i].model : "", OWN_TEXT);
		e->model[OWN_TEXT] = '\0';
		e->said = -2; /* said again, with its name as it is now */
	}
	n_own = n;
	k_mutex_unlock(&own_mtx);
	k_sem_give(&wake);
	return 0;
}

void pkz_modbus_heard(const char *iface, uint8_t unit, bool answered)
{
	bool changed = false;

	k_mutex_lock(&own_mtx, K_FOREVER);
	struct mb_own *e = iface != NULL ? own_find(own, n_own, iface, unit) : NULL;

	if (e != NULL && answered) {
		e->misses = 0;
		e->heard = pkz_time_ok() ? pkz_now_ms() : e->heard;
		changed = e->online != 1;
		e->online = 1;
	} else if (e != NULL && e->misses < UINT8_MAX && ++e->misses >= OWN_OFFLINE_AFTER &&
		   e->online != 0) {
		e->online = 0;
		changed = true;
	}
	k_mutex_unlock(&own_mtx);
	if (changed) {
		k_sem_give(&wake);
	}
}

static void own_report(const struct mb_own *e)
{
	bool polled;
	const char *bus = iface_bus(e->iface, e->unit, &polled);
	char key[64];

	if (bus == NULL) {
		return;
	}
	snprintk(key, sizeof(key), "modbus:%s.%s.%u", pkz_creds.eui, bus, e->unit);
	body_start();
	put("\"host_polled\":true,\"name\":");
	put_str(e->name, OWN_TEXT);
	if (e->model[0] != '\0') {
		put(",\"model\":");
		put_str(e->model, OWN_TEXT);
	}
	if (e->online >= 0) {
		put(",\"online\":%s", e->online ? "true" : "false");
	}
	if (e->heard > 0) {
		put(",\"last_heard\":");
		put_ts(e->heard);
	}
	put("}");
	emit(key, "state");
}

/* Each own unit whose answer changed, or that was not said for OWN_EVERY_MS. */
void pkz_mb_own_step(int64_t now)
{
	if (!pkz_creds.enrolled || !pkz_time_ok()) {
		return;
	}
	for (int i = 0;; i++) {
		struct mb_own e;
		bool due;

		k_mutex_lock(&own_mtx, K_FOREVER);
		if (i >= n_own) {
			k_mutex_unlock(&own_mtx);
			return;
		}
		due = own[i].said != own[i].online || now - own[i].said_at >= OWN_EVERY_MS;
		if (due) {
			own[i].said = own[i].online;
			own[i].said_at = now;
			e = own[i];
		}
		k_mutex_unlock(&own_mtx);
		if (due) {
			own_report(&e);
		}
	}
}

static bool own_has(const char *iface, uint8_t unit)
{
	bool has;

	k_mutex_lock(&own_mtx, K_FOREVER);
	has = own_find(own, n_own, iface, unit) != NULL;
	k_mutex_unlock(&own_mtx);
	return has;
}

/* ------------------------------------------------------------ scanning */

/*
 * A scan is asked of the bridge's thread and taken a step at a time between
 * its polls: no lock of its own, since Zephyr's client lock already keeps every
 * user of an interface (the application's, the bridge's, this) apart on the
 * wire. What it found that the configuration does not poll goes to Pulzr as
 * `state`, which Pulzr lists as found under the device.
 */
static K_MUTEX_DEFINE(scan_mtx);
static struct pkz_modbus_scan scan;
static struct pkz_modbus_scan_req scan_req;

int pkz_modbus_probe(const char *iface, uint8_t unit, uint8_t function, uint16_t address,
		     uint16_t regs[2])
{
	int i = modbus_iface_get_by_name(iface);

	if (i < 0) {
		return -ENODEV;
	}
	return function == 4 ? modbus_read_input_regs(i, unit, address, regs, 2)
			     : modbus_read_holding_regs(i, unit, address, regs, 2);
}

int pkz_modbus_scan(const struct pkz_modbus_scan_req *req)
{
	int ret = 0;

	if (req->iface == NULL || strlen(req->iface) >= sizeof(scan.iface) ||
	    strncmp(req->iface, "RAW_", 4) == 0 || req->first < 1 || req->last > 247 ||
	    req->first > req->last || !(req->function == 0 || req->function == 3 ||
					req->function == 4)) {
		return -EINVAL;
	}
	if (modbus_iface_get_by_name(req->iface) < 0) {
		return -ENODEV;
	}
	k_mutex_lock(&scan_mtx, K_FOREVER);
	if (scan.running) {
		ret = -EBUSY;
	} else {
		scan_req = *req;
		scan_req.function = req->function ? req->function : 3;
		memset(&scan, 0, sizeof(scan));
		strcpy(scan.iface, req->iface);
		scan.first = req->first;
		scan.last = req->last;
		scan.next = req->first;
		scan.running = true;
	}
	k_mutex_unlock(&scan_mtx);
	if (ret == 0) {
		LOG_INF("modbus: scanning %s %u-%u", req->iface, req->first, req->last);
		k_sem_give(&wake);
	}
	return ret;
}

void pkz_modbus_scan_status(struct pkz_modbus_scan *out)
{
	k_mutex_lock(&scan_mtx, K_FOREVER);
	*out = scan;
	k_mutex_unlock(&scan_mtx);
}

/* Pulzr learns of a unit nobody polls from its first message: this one. */
static void report_found(const struct pkz_modbus_scan_req *req, const struct pkz_modbus_hit *h)
{
	bool polled;
	const char *bus;
	char key[64];

	if (!pkz_creds.enrolled || !pkz_time_ok()) {
		return;
	}
	/* Polled already, by the bridge or the application, and reported as such. */
	bus = iface_bus(req->iface, h->unit, &polled);
	if (bus == NULL || polled || own_has(req->iface, h->unit)) {
		return;
	}
	snprintk(key, sizeof(key), "modbus:%s.%s.%u", pkz_creds.eui, bus, h->unit);
	body_start();
	put("\"online\":true,\"last_heard\":");
	put_ts(pkz_now_ms());
	put(",\"diag\":{\"scan\":{\"function\":%u,\"address\":%u,", req->function,
	    req->address);
	if (h->err > 0) {
		put("\"exception\":%d}}}", h->err);
	} else {
		put("\"regs\":[%u,%u]}}}", h->regs[0], h->regs[1]);
	}
	emit(key, "state");
}

bool pkz_mb_scan_step(void)
{
	struct pkz_modbus_scan_req req;
	char iface[sizeof(scan.iface)];

	for (int k = 0; k < CONFIG_PKZ_MODBUS_SCAN_STEP; k++) {
		struct pkz_modbus_hit h = { 0 };
		uint8_t next;
		int ret;

		/* The scan's own copy: a new one may start once this one is done. */
		k_mutex_lock(&scan_mtx, K_FOREVER);
		h.unit = scan.running ? scan.next : 0;
		req = scan_req;
		strcpy(iface, scan.iface);
		k_mutex_unlock(&scan_mtx);
		if (h.unit == 0) {
			return false;
		}
		req.iface = iface;
		ret = pkz_modbus_probe(iface, h.unit, req.function, req.address, h.regs);
		/* Anything else Zephyr's client says of a reply (-EMSGSIZE too short or
		 * long, -EINVAL a wrong byte count) is a garbled reply too, as noise or
		 * A and B swapped make them: the scan goes on. */
		if (ret < 0 && ret != -ETIMEDOUT && ret != -ENODEV) {
			ret = -EIO;
		}
		h.err = (int8_t)CLAMP(ret, -128, 127);

		k_mutex_lock(&scan_mtx, K_FOREVER);
		if (ret == -ETIMEDOUT) {
			scan.timeouts++;
		} else if (ret != -ENODEV) {
			if (scan.n_hits < ARRAY_SIZE(scan.hits)) {
				scan.hits[scan.n_hits++] = h;
			} else {
				scan.dropped++;
			}
		} else {
			/* the interface itself is gone: no point asking the rest */
			LOG_ERR("modbus: scan of %s stopped at %u: %d", iface, h.unit, ret);
			scan.last = h.unit;
		}
		scan.next = h.unit < scan.last ? h.unit + 1 : 0;
		scan.running = scan.next != 0;
		next = scan.next;
		if (!scan.running) {
			LOG_INF("modbus: scan of %s done, %u answered, %u silent", iface,
				scan.n_hits + scan.dropped, scan.timeouts);
		}
		k_mutex_unlock(&scan_mtx);

		if (ret != -ETIMEDOUT) {
			LOG_INF("modbus: %s unit %u: %d", iface, h.unit, ret);
		}
		if (ret >= 0) {
			report_found(&req, &h);
		}
		if (req.progress != NULL) {
			req.progress(ret == -ETIMEDOUT ? NULL : &h, next, req.user);
		}
		if (next == 0) {
			return false;
		}
	}
	return true;
}

/* ------------------------------------------------------------ commands */

struct write_op {
	struct req r;
	uint16_t regs[2];
	uint8_t bits[1];
	uint16_t field;
	struct pkz_val value;
};

static int plan_one(struct mb_unit *u, int idx, const struct pkz_val *v, struct write_op *op,
		    char *err, size_t err_size)
{
	struct mb_field *f = &tab.fields[u->first + idx];

	if (!f->writable) {
		return why(err, err_size, "%s is read only", f->id);
	}
	op->r.regs = op->regs;
	op->r.bits = op->bits;
	op->field = idx;
	op->value = *v;
	return encode(f, v, &op->r, err, err_size);
}

static int find_field(struct mb_unit *u, const char *id, size_t len)
{
	for (int i = 0; i < u->n; i++) {
		const char *fid = tab.fields[u->first + i].id;

		if (strlen(fid) == len && memcmp(fid, id, len) == 0) {
			return i;
		}
	}
	return -ENOENT;
}

/* Every write of a command, all checked before the first is made. */
static int plan_write(struct mb_unit *u, bool settings, const struct pkz_val *params,
		      struct write_op *ops, char *err, size_t err_size)
{
	static const char *const keys[] = { "field", "address", "function", "value", NULL };
	struct pkz_val v, fv;
	struct pkz_iter it;
	const char *k;
	size_t klen;
	int n = 0, ret, idx = -ENOENT;
	double a, fn;

	if (params->type != PKZ_T_OBJECT) {
		return why(err, err_size, settings ? "no settings given" : "value missing");
	}
	if (settings) {
		if (pkz_iter_init(&it, params) < 0) {
			return -EINVAL;
		}
		while ((ret = pkz_iter_next(&it, &k, &klen, &v)) == 1) {
			idx = find_field(u, k, klen);
			if (idx < 0 || n >= u->n) {
				return why(err, err_size, "no field %.*s", (int)klen, k);
			}
			ret = plan_one(u, idx, &v, &ops[n], err, err_size);
			if (ret < 0) {
				return ret;
			}
			/* In field order, as pulzr-edge writes them. */
			for (int j = n++; j > 0 && ops[j - 1].field > ops[j].field; j--) {
				struct write_op t = ops[j];

				ops[j] = ops[j - 1];
				ops[j - 1] = t;
			}
		}
		return n == 0 ? why(err, err_size, "no settings given") : n;
	}
	if (pkz_obj_get(params, "value", &v) < 0) {
		return why(err, err_size, "value missing");
	}
	if (only(params, keys, &k, &klen) < 0) {
		return why(err, err_size, "unknown parameter");
	}
	ret = pkz_get_num(params, "address", &a);
	if ((pkz_obj_get(params, "field", &fv) == 0) == (ret != -ENOENT)) {
		return why(err, err_size, "give field or address");
	}
	if (ret == -ENOENT) {
		char id[FIELD_ID_MAX + 1];

		if (fv.type == PKZ_T_STRING && pkz_val_str(&fv, id, sizeof(id)) >= 0) {
			idx = find_field(u, id, strlen(id));
		}
	} else if (ret < 0) {
		return why(err, err_size, "address must be a number");
	} else {
		ret = pkz_get_num(params, "function", &fn);
		for (int i = 0; i < u->n && idx < 0; i++) {
			const struct mb_field *f = &tab.fields[u->first + i];

			if (f->address == a && (ret < 0 || f->function == fn)) {
				idx = i;
			}
		}
	}
	if (idx < 0) {
		return why(err, err_size, "no such register in the map");
	}
	ret = plan_one(u, idx, &v, &ops[0], err, err_size);
	return ret < 0 ? ret : 1;
}

static void put_written(struct mb_unit *u, const struct write_op *ops, int n)
{
	for (int i = 0; i < n; i++) {
		const struct pkz_val *v = &ops[i].value;

		put("%s\"%s\":", i ? "," : "", tab.fields[u->first + ops[i].field].id);
		if (v->type == PKZ_T_BOOL) {
			put(v->b ? "true" : "false");
		} else {
			put_num(v->num);
		}
	}
}

static bool id_ok(const char *id)
{
	size_t n = strlen(id);

	for (const char *p = id; *p != '\0'; p++) {
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
		      (*p >= '0' && *p <= '9') || *p == '-')) {
			return false;
		}
	}
	return n >= 8 && n <= 64;
}

void pkz_mb_run_cmd(const struct pkz_mb_cmd *c)
{
	static struct write_op ops[CONFIG_PKZ_MODBUS_FIELDS_MAX];
	static char err[160];
	struct pkz_val req, params, name;
	struct mb_unit *u = NULL;
	const char *status = "refused", *reason = "invalid", *detail = err;
	char id[65], key[64];
	double v, expires;
	int n, done, ret = 0;

	if (pkz_val_doc(&req, PKZ_FMT_JSON, c->body, c->len) < 0 ||
	    pkz_get_str(&req, "id", id, sizeof(id)) < 0 || !id_ok(id)) {
		LOG_WRN("%s: command without a usable id", c->key);
		return;
	}
	strcpy(key, c->key);
	for (int i = 0; i < tab.n_units && u == NULL; i++) {
		unit_key(&tab.units[i], key, sizeof(key));
		u = strcmp(key, c->key) == 0 ? &tab.units[i] : NULL;
	}
	if (u == NULL) {
		strcpy(key, c->key);
		reason = "unknown";
		detail = "no such device on this gateway";
		goto answer;
	}
	if (pkz_get_num(&req, "v", &v) < 0 || v != 1) {
		detail = "unsupported protocol version";
		goto answer;
	}
	if (pkz_obj_get(&req, "name", &name) < 0 ||
	    !(pkz_val_streq(&name, "settings.set") || pkz_val_streq(&name, "register.write"))) {
		reason = "unknown";
		detail = "this adapter supports settings.set and register.write";
		goto answer;
	}
	/* The device's local switch covers the units behind it too. */
	if (!pkz_remote()) {
		reason = "local_only";
		detail = "the device takes local commands only";
		goto answer;
	}
	if (pkz_get_num(&req, "expires", &expires) == 0 && expires * 1000 < pkz_now_ms()) {
		status = "failed";
		reason = "expired";
		detail = NULL;
		goto answer;
	}
	if (pkz_obj_get(&req, "params", &params) < 0) {
		params.type = PKZ_T_NULL;
	}
	n = plan_write(u, pkz_val_streq(&name, "settings.set"), &params, ops, err, sizeof(err));
	if (n < 0) {
		goto answer;
	}
	emit_res(key, id, "queued", NULL, NULL);
	emit_res(key, id, "sent", NULL, NULL);
	for (done = 0; done < n && ret == 0; done++) {
		ret = request(&tab.buses[u->bus], u->id, &ops[done].r);
	}
	if (ret != 0) {
		done--;
	}
	/* What was written is the device's setting now, even when a later write failed. */
	if (ret == 0) {
		emit_res(key, id, "delivered", NULL, NULL);
	}
	if (done > 0) {
		body_start();
		put("\"values\":{");
		put_written(u, ops, done);
		put("},\"by\":\"%s\"}", id);
		emit(key, "settings");
	}
	if (ret != 0) {
		int len = snprintk(err, sizeof(err), "%s (%d)",
				   ret < 0 ? "no answer from the device"
					   : "the device refused the write", ret);

		for (int i = 0; i < done; i++) {
			len += snprintk(err + len, sizeof(err) - len, "%s %s",
					i ? "," : "; already written:",
					tab.fields[u->first + ops[i].field].id);
		}
		status = "failed";
		reason = ret < 0 ? "undeliverable" : "error";
		goto answer;
	}
	body_start();
	put("\"id\":\"%s\",\"status\":\"ok\",\"data\":{", id);
	put_written(u, ops, n);
	put("}}");
	emit(key, "cmd/res");
	/* Read the new values back at once. */
	for (int i = 0; i < u->n; i++) {
		tab.fields[u->first + i].due = k_uptime_get();
	}
	return;
answer:
	emit_res(key, id, status, reason, detail);
}

int pkz_mb_cmd_in(const struct pkz_mb_cmd *c)
{
	int ret = k_msgq_put(&mb_cmds, c, K_NO_WAIT);

	if (ret == 0) {
		k_sem_give(&wake);
	} else {
		LOG_WRN("%s: command dropped, %d waiting", c->key, CONFIG_PKZ_MODBUS_CMD_QUEUE);
	}
	return ret;
}

/* ------------------------------------------------------------ configuration */

int pkz_mb_configure(enum pkz_fmt fmt, const void *buf, size_t len, char *err, size_t err_size)
{
	static struct mb_table check;
	static K_MUTEX_DEFINE(check_mtx);
	struct pkz_val v;
	int ret;

	if (len > CONFIG_PKZ_MODBUS_CONFIG_MAX) {
		return why(err, err_size, "larger than %d bytes (CONFIG_PKZ_MODBUS_CONFIG_MAX)",
			   CONFIG_PKZ_MODBUS_CONFIG_MAX);
	}
	if (pkz_val_doc(&v, fmt, buf, len) < 0) {
		return why(err, err_size, "not an object");
	}
	k_mutex_lock(&check_mtx, K_FOREVER);
	ret = parse(&v, &check, err, err_size);
	k_mutex_unlock(&check_mtx);
	if (ret < 0) {
		return ret;
	}
	k_mutex_lock(&doc_mtx, K_FOREVER);
	doc[0] = fmt;
	memcpy(&doc[1], buf, len);
	doc_len = len + 1;
	ret = settings_save_one("pkz/mb/doc", doc, doc_len);
	k_mutex_unlock(&doc_mtx);
	if (ret < 0) {
		why(err, err_size, "not kept: %d", ret);
		return ret;
	}
	atomic_set(&reload, 1);
	k_sem_give(&wake);
	return 0;
}

int pkz_modbus_config(const char *json, size_t len)
{
	return pkz_mb_configure(PKZ_FMT_JSON, json, len, NULL, 0);
}

static int mb_set(const char *name, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	ssize_t n;

	if (!settings_name_steq(name, "doc", NULL) || len > sizeof(doc)) {
		return -ENOENT;
	}
	k_mutex_lock(&doc_mtx, K_FOREVER);
	n = read_cb(cb_arg, doc, len);
	doc_len = n > 1 ? n : 0;
	k_mutex_unlock(&doc_mtx);
	atomic_set(&reload, 1);
	return n < 0 ? n : 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(pkz_mb, "pkz/mb", NULL, mb_set, NULL, NULL);

static const struct pkz_schema_prop config_props[] = {
	{ .name = "buses", .type = PKZ_T_ARRAY, .required = true },
};
static const struct pkz_schema config_schema = {
	.props = config_props,
	.n_props = ARRAY_SIZE(config_props),
};

static enum pkz_reason modbus_config(struct pkz_cmd *cmd, const struct pkz_val *params,
				     struct pkz_writer *data)
{
	int ret = pkz_mb_configure(params->fmt, params->str, params->len, cmd->detail,
				   sizeof(cmd->detail));

	if (ret == -EINVAL) {
		return PKZ_INVALID;
	}
	return ret < 0 ? PKZ_ERROR : PKZ_OK;
}

PKZ_COMMAND_DEFINE("modbus.config", &config_schema, modbus_config);

/* ------------------------------------------------------------ the thread */

K_THREAD_STACK_DEFINE(mb_stack, CONFIG_PKZ_MODBUS_STACK_SIZE);
static struct k_thread mb_thread;

static void mb_main(void *a, void *b, void *c)
{
	struct pkz_mb_cmd cmd;
	int64_t next = 0;

	for (;;) {
		int64_t wait = next - k_uptime_get();

		(void)k_sem_take(&wake, wait <= 0 ? K_NO_WAIT : K_MSEC(MIN(wait, 60000)));
		/* Commands first: a person is waiting on them. */
		while (k_msgq_get(&mb_cmds, &cmd, K_NO_WAIT) == 0) {
			pkz_mb_run_cmd(&cmd);
		}
		next = pkz_mb_poll(k_uptime_get());
		pkz_mb_own_step(k_uptime_get());
		/* A scan goes on between polls, without waiting. */
		if (pkz_mb_scan_step()) {
			next = k_uptime_get();
		}
	}
}

void pkz_mb_start(void)
{
	k_mutex_lock(&doc_mtx, K_FOREVER);
	if (doc_len == 0 && pkz_cfg()->modbus != NULL) {
		/* The application's default, until the network sends one. */
		size_t len = MIN(strlen(pkz_cfg()->modbus), sizeof(doc) - 1);

		doc[0] = PKZ_FMT_JSON;
		memcpy(&doc[1], pkz_cfg()->modbus, len);
		doc_len = len + 1;
	}
	k_mutex_unlock(&doc_mtx);
	atomic_set(&reload, 1);
	k_thread_create(&mb_thread, mb_stack, K_THREAD_STACK_SIZEOF(mb_stack), mb_main, NULL,
			NULL, NULL, CONFIG_PKZ_MODBUS_PRIORITY, 0, K_NO_WAIT);
	k_thread_name_set(&mb_thread, "pkz_mb");
}

#if defined(CONFIG_PKZ_SHELL)
#include <zephyr/shell/shell.h>

void pkz_mb_shell(const struct shell *sh)
{
	char key[64];

	shell_print(sh, "modbus:    %u buses, %u units, %u fields", tab.n_buses, tab.n_units,
		    tab.n_fields);
	for (int i = 0; i < tab.n_units; i++) {
		const struct mb_unit *u = &tab.units[i];

		unit_key(u, key, sizeof(key));
		shell_print(sh, "  %s %s (%s)", key,
			    u->online < 0 ? "not polled" : u->online ? "online" : "offline",
			    u->model);
	}
	k_mutex_lock(&own_mtx, K_FOREVER);
	for (int i = 0; i < n_own; i++) {
		shell_print(sh, "  %s.%u %s (%s, the application's)", own[i].iface, own[i].unit,
			    own[i].name, own[i].online < 0 ? "not heard" :
			    own[i].online ? "online" : "offline");
	}
	k_mutex_unlock(&own_mtx);
}
#endif
