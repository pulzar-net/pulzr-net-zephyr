/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#include <zcbor_decode.h>
#include <zcbor_encode.h>
#include <parkeze/pkz_value.h>

/* Big enough for any number a protocol document carries as text. */
#define NUM_TEXT_MAX 40

static int json_scalar(const struct json_token *tok, struct pkz_val *out)
{
	char text[NUM_TEXT_MAX];
	size_t len = tok->end - tok->start;
	char *end;

	out->fmt = PKZ_FMT_JSON;
	switch (tok->type) {
	case JSON_TOK_TRUE:
	case JSON_TOK_FALSE:
		out->type = PKZ_T_BOOL;
		out->b = tok->type == JSON_TOK_TRUE;
		return 0;
	case JSON_TOK_NULL:
		out->type = PKZ_T_NULL;
		return 0;
	case JSON_TOK_STRING:
		out->type = PKZ_T_STRING;
		out->str = tok->start;
		out->len = len;
		return 0;
	case JSON_TOK_OBJECT_START:
	case JSON_TOK_ARRAY_START:
		out->type = tok->type == JSON_TOK_OBJECT_START ? PKZ_T_OBJECT : PKZ_T_ARRAY;
		out->str = tok->start;
		out->len = len;
		return 0;
	case JSON_TOK_NUMBER:
		if (len >= sizeof(text)) {
			return -EINVAL;
		}
		memcpy(text, tok->start, len);
		text[len] = '\0';
		out->num = strtod(text, &end);
		if (end != text + len) {
			return -EINVAL;
		}
		if (strpbrk(text, ".eE") == NULL) {
			out->type = PKZ_T_INT;
			out->i = strtoll(text, NULL, 10);
		} else {
			out->type = PKZ_T_NUMBER;
			out->i = (int64_t)out->num;
		}
		return 0;
	default:
		return -EINVAL;
	}
}

static int cbor_value(zcbor_state_t *zs, struct pkz_val *out)
{
	const uint8_t *start = zs->payload;
	uint8_t hdr;
	struct zcbor_string s;

	if (zs->payload >= zs->payload_end) {
		return -EINVAL;
	}
	hdr = *zs->payload;
	out->fmt = PKZ_FMT_CBOR;

	switch (ZCBOR_MAJOR_TYPE(hdr)) {
	case ZCBOR_MAJOR_TYPE_PINT:
	case ZCBOR_MAJOR_TYPE_NINT:
		if (!zcbor_int64_decode(zs, &out->i)) {
			return -EINVAL;
		}
		out->type = PKZ_T_INT;
		out->num = (double)out->i;
		return 0;
	case ZCBOR_MAJOR_TYPE_TSTR:
		if (!zcbor_tstr_decode(zs, &s)) {
			return -EINVAL;
		}
		out->type = PKZ_T_STRING;
		out->str = (const char *)s.value;
		out->len = s.len;
		return 0;
	case ZCBOR_MAJOR_TYPE_MAP:
	case ZCBOR_MAJOR_TYPE_LIST:
		if (!zcbor_any_skip(zs, NULL)) {
			return -EINVAL;
		}
		out->type = ZCBOR_MAJOR_TYPE(hdr) == ZCBOR_MAJOR_TYPE_MAP ? PKZ_T_OBJECT
									   : PKZ_T_ARRAY;
		out->str = (const char *)start;
		out->len = zs->payload - start;
		return 0;
	case ZCBOR_MAJOR_TYPE_SIMPLE:
		switch (hdr & 0x1f) {
		case 20:
		case 21:
			if (!zcbor_bool_decode(zs, &out->b)) {
				return -EINVAL;
			}
			out->type = PKZ_T_BOOL;
			return 0;
		case 22:
		case 23:
			if (!zcbor_any_skip(zs, NULL)) {
				return -EINVAL;
			}
			out->type = PKZ_T_NULL;
			return 0;
		default:
			if (!zcbor_float_decode(zs, &out->num)) {
				return -EINVAL;
			}
			out->type = PKZ_T_NUMBER;
			out->i = (int64_t)out->num;
			return 0;
		}
	default:
		/* Tags and byte strings have no place in the protocol's documents. */
		if (!zcbor_any_skip(zs, NULL)) {
			return -EINVAL;
		}
		out->type = PKZ_T_NONE;
		return 0;
	}
}

int pkz_val_doc(struct pkz_val *out, enum pkz_fmt fmt, const void *buf, size_t len)
{
	const uint8_t *b = buf;

	memset(out, 0, sizeof(*out));
	out->fmt = fmt;
	out->str = buf;
	out->len = len;

	if (fmt == PKZ_FMT_CBOR) {
		if (len == 0 || ZCBOR_MAJOR_TYPE(b[0]) != ZCBOR_MAJOR_TYPE_MAP) {
			return -EINVAL;
		}
	} else {
		/* Skip leading whitespace to find the object. */
		while (len > 0 && (*b == ' ' || *b == '\t' || *b == '\r' || *b == '\n')) {
			b++;
			len--;
		}
		if (len == 0 || *b != '{') {
			return -EINVAL;
		}
		out->str = (const char *)b;
		out->len = len;
	}
	out->type = PKZ_T_OBJECT;
	return 0;
}

static bool json_space(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/*
 * One item of a JSON array. Zephyr's JSON library walks only objects member by
 * member (and arrays only of objects, by descriptor), so an array's items are
 * found here. The text was already lexed whole when its container's span was
 * taken, so only the item boundaries are needed: a comma outside strings and
 * outside nested brackets.
 */
static int json_item(struct pkz_iter *it, struct pkz_val *val)
{
	const char *p = it->jarr.pos;
	const char *end = it->jarr.end;
	const char *start, *stop;
	int depth = 0;
	bool in_str = false;
	struct json_token tok = {0};

	while (p < end && json_space(*p)) {
		p++;
	}
	if (p >= end) {
		return 0;
	}
	start = p;
	for (; p < end; p++) {
		if (in_str) {
			if (*p == '\\') {
				p++;
			} else if (*p == '"') {
				in_str = false;
			}
		} else if (*p == '"') {
			in_str = true;
		} else if (*p == '{' || *p == '[') {
			depth++;
		} else if (*p == '}' || *p == ']') {
			depth--;
		} else if (*p == ',' && depth == 0) {
			break;
		}
	}
	stop = p;
	while (stop > start && json_space(stop[-1])) {
		stop--;
	}
	it->jarr.pos = p < end ? p + 1 : end;

	tok.start = (char *)start;
	tok.end = (char *)stop;
	switch (*start) {
	case '{':
		tok.type = JSON_TOK_OBJECT_START;
		break;
	case '[':
		tok.type = JSON_TOK_ARRAY_START;
		break;
	case '"':
		if (stop - start < 2) {
			return -EINVAL;
		}
		tok.type = JSON_TOK_STRING;
		tok.start++;
		tok.end--;
		break;
	case 't':
		tok.type = JSON_TOK_TRUE;
		break;
	case 'f':
		tok.type = JSON_TOK_FALSE;
		break;
	case 'n':
		tok.type = JSON_TOK_NULL;
		break;
	default:
		tok.type = JSON_TOK_NUMBER;
		break;
	}
	return json_scalar(&tok, val) < 0 ? -EINVAL : 1;
}

int pkz_iter_init(struct pkz_iter *it, const struct pkz_val *v)
{
	if (v->type != PKZ_T_OBJECT && v->type != PKZ_T_ARRAY) {
		return -EINVAL;
	}
	it->fmt = v->fmt;
	it->array = v->type == PKZ_T_ARRAY;
	it->index = 0;
	if (v->fmt == PKZ_FMT_JSON) {
		if (it->array) {
			/* Inside the brackets. */
			it->jarr.pos = v->str + 1;
			it->jarr.end = v->str + v->len - 1;
			return v->len >= 2 ? 0 : -EINVAL;
		}
		/* The walker only reads; its API is not const. */
		return json_obj_separate_parse_init(&it->json, (char *)v->str, v->len);
	}
	zcbor_new_decode_state(it->cbor, ARRAY_SIZE(it->cbor), (const uint8_t *)v->str, v->len, 1,
			       NULL, 0);
	if (it->array) {
		return zcbor_list_start_decode(it->cbor) ? 0 : -EINVAL;
	}
	return zcbor_map_start_decode(it->cbor) ? 0 : -EINVAL;
}

int pkz_iter_next(struct pkz_iter *it, const char **key, size_t *key_len, struct pkz_val *val)
{
	int ret;

	memset(val, 0, sizeof(*val));

	if (it->array) {
		*key = NULL;
		*key_len = it->index;
		if (it->fmt == PKZ_FMT_JSON) {
			ret = json_item(it, val);
		} else if (zcbor_array_at_end(it->cbor)) {
			ret = 0;
		} else {
			ret = cbor_value(it->cbor, val) < 0 ? -EINVAL : 1;
		}
		it->index += ret > 0;
		return ret;
	}

	if (it->fmt == PKZ_FMT_JSON) {
		struct json_obj_key_value kv = {0};

		ret = json_obj_next_key_value(&it->json, &kv);
		/*
		 * Zephyr's walker refuses a member whose value is null, but only
		 * after reading the key and the null, so the walk can go on from
		 * there. The protocol has nulls (enrollment's "wireguard": null).
		 */
		if (ret == -EINVAL && kv.key != NULL && kv.value.type == JSON_TOK_NULL) {
			ret = 0;
		}
		if (ret < 0) {
			return ret;
		}
		if (kv.key == NULL) {
			return 0;
		}
		*key = kv.key;
		*key_len = kv.key_len;
		ret = json_scalar(&kv.value, val);
		return ret < 0 ? ret : 1;
	}

	struct zcbor_string k;

	if (zcbor_array_at_end(it->cbor)) {
		return 0;
	}
	if (!zcbor_tstr_decode(it->cbor, &k)) {
		return -EINVAL;
	}
	*key = (const char *)k.value;
	*key_len = k.len;
	return cbor_value(it->cbor, val) < 0 ? -EINVAL : 1;
}

int pkz_obj_get(const struct pkz_val *obj, const char *key, struct pkz_val *out)
{
	struct pkz_iter it;
	const char *k;
	size_t klen;
	size_t want = strlen(key);
	int ret = pkz_iter_init(&it, obj);

	if (ret < 0) {
		return ret;
	}
	while ((ret = pkz_iter_next(&it, &k, &klen, out)) > 0) {
		if (klen == want && memcmp(k, key, want) == 0) {
			return 0;
		}
	}
	return ret < 0 ? ret : -ENOENT;
}

static int hex4(const char *s, uint32_t *out)
{
	char text[5];
	char *end;

	memcpy(text, s, 4);
	text[4] = '\0';
	*out = strtoul(text, &end, 16);
	return end == text + 4 ? 0 : -EINVAL;
}

static size_t utf8_put(uint32_t cp, char *dst)
{
	if (cp < 0x80) {
		dst[0] = cp;
		return 1;
	}
	if (cp < 0x800) {
		dst[0] = 0xc0 | (cp >> 6);
		dst[1] = 0x80 | (cp & 0x3f);
		return 2;
	}
	if (cp < 0x10000) {
		dst[0] = 0xe0 | (cp >> 12);
		dst[1] = 0x80 | ((cp >> 6) & 0x3f);
		dst[2] = 0x80 | (cp & 0x3f);
		return 3;
	}
	dst[0] = 0xf0 | (cp >> 18);
	dst[1] = 0x80 | ((cp >> 12) & 0x3f);
	dst[2] = 0x80 | ((cp >> 6) & 0x3f);
	dst[3] = 0x80 | (cp & 0x3f);
	return 4;
}

/*
 * Zephyr's JSON library unescapes only into the fields of a descriptor-parsed
 * struct and keeps its unescape routine private, so strings walked member by
 * member are unescaped here. The lexer has already rejected bad escapes.
 */
static int json_unescape(const char *src, size_t len, char *buf, size_t size)
{
	size_t o = 0;

	for (size_t i = 0; i < len; i++) {
		char tmp[4];
		size_t n = 1;
		uint32_t cp, lo;

		tmp[0] = src[i];
		if (src[i] == '\\' && i + 1 < len) {
			i++;
			switch (src[i]) {
			case 'b': tmp[0] = '\b'; break;
			case 'f': tmp[0] = '\f'; break;
			case 'n': tmp[0] = '\n'; break;
			case 'r': tmp[0] = '\r'; break;
			case 't': tmp[0] = '\t'; break;
			case 'u':
				if (i + 4 >= len || hex4(&src[i + 1], &cp) < 0) {
					return -EINVAL;
				}
				i += 4;
				/* A surrogate pair is one code point. */
				if (cp >= 0xd800 && cp < 0xdc00 && i + 6 < len && src[i + 1] == '\\' &&
				    src[i + 2] == 'u' && hex4(&src[i + 3], &lo) == 0 &&
				    lo >= 0xdc00 && lo < 0xe000) {
					cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
					i += 6;
				}
				n = utf8_put(cp, tmp);
				break;
			default: tmp[0] = src[i]; break;
			}
		}
		if (o + n >= size) {
			return -ENOSPC;
		}
		memcpy(&buf[o], tmp, n);
		o += n;
	}
	buf[o] = '\0';
	return o;
}

int pkz_val_str(const struct pkz_val *v, char *buf, size_t size)
{
	if (v->type != PKZ_T_STRING || size == 0) {
		return -EINVAL;
	}
	if (v->fmt == PKZ_FMT_JSON) {
		return json_unescape(v->str, v->len, buf, size);
	}
	if (v->len >= size) {
		return -ENOSPC;
	}
	memcpy(buf, v->str, v->len);
	buf[v->len] = '\0';
	return v->len;
}

bool pkz_val_streq(const struct pkz_val *v, const char *s)
{
	size_t n = strlen(s);

	if (v->type != PKZ_T_STRING) {
		return false;
	}
	if (v->fmt == PKZ_FMT_JSON && memchr(v->str, '\\', v->len) != NULL) {
		char buf[64];

		return pkz_val_str(v, buf, sizeof(buf)) >= 0 && strcmp(buf, s) == 0;
	}
	return v->len == n && memcmp(v->str, s, n) == 0;
}

int pkz_get_num(const struct pkz_val *obj, const char *key, double *out)
{
	struct pkz_val v;
	int ret = pkz_obj_get(obj, key, &v);

	if (ret < 0) {
		return ret;
	}
	if (v.type != PKZ_T_INT && v.type != PKZ_T_NUMBER) {
		return -EINVAL;
	}
	*out = v.num;
	return 0;
}

int pkz_get_bool(const struct pkz_val *obj, const char *key, bool *out)
{
	struct pkz_val v;
	int ret = pkz_obj_get(obj, key, &v);

	if (ret < 0) {
		return ret;
	}
	if (v.type != PKZ_T_BOOL) {
		return -EINVAL;
	}
	*out = v.b;
	return 0;
}

int pkz_get_str(const struct pkz_val *obj, const char *key, char *buf, size_t size)
{
	struct pkz_val v;
	int ret = pkz_obj_get(obj, key, &v);

	return ret < 0 ? ret : pkz_val_str(&v, buf, size);
}

static size_t str_chars(const struct pkz_val *v)
{
	size_t n = 0;

	/* maxLength counts characters, so continuation bytes do not count. */
	for (size_t i = 0; i < v->len; i++) {
		if ((v->str[i] & 0xc0) != 0x80) {
			n++;
		}
	}
	return n;
}

static bool array_ok(const struct pkz_schema_prop *p, const struct pkz_val *arr)
{
	struct pkz_iter it;
	struct pkz_val item;
	const char *k;
	size_t n;
	int ret;

	if (pkz_iter_init(&it, arr) < 0) {
		return false;
	}
	while ((ret = pkz_iter_next(&it, &k, &n, &item)) > 0) {
		if (p->items != NULL && !pkz_schema_prop_ok(p->items, &item)) {
			return false;
		}
	}
	return ret == 0 && it.index >= p->min_items && (p->max_items == 0 || it.index <= p->max_items);
}

bool pkz_schema_prop_ok(const struct pkz_schema_prop *p, const struct pkz_val *v)
{
	double x;

	switch (p->type) {
	case PKZ_T_BOOL:
		return v->type == PKZ_T_BOOL;
	case PKZ_T_INT:
		if (v->type == PKZ_T_NUMBER && v->num == floor(v->num)) {
			x = v->num;
		} else if (v->type == PKZ_T_INT) {
			x = v->num;
		} else {
			return false;
		}
		return (!p->has_min || x >= p->min) && (!p->has_max || x <= p->max);
	case PKZ_T_NUMBER:
		if (v->type != PKZ_T_INT && v->type != PKZ_T_NUMBER) {
			return false;
		}
		x = v->num;
		return isfinite(x) && (!p->has_min || x >= p->min) && (!p->has_max || x <= p->max);
	case PKZ_T_STRING:
		if (v->type != PKZ_T_STRING) {
			return false;
		}
		if (p->max_len != 0 && str_chars(v) > p->max_len) {
			return false;
		}
		if (p->enums == NULL) {
			return true;
		}
		for (size_t i = 0; i < p->n_enums; i++) {
			if (pkz_val_streq(v, p->enums[i])) {
				return true;
			}
		}
		return false;
	case PKZ_T_OBJECT: {
		const char *bad;
		size_t bad_len;

		return v->type == PKZ_T_OBJECT &&
		       (p->object == NULL || pkz_schema_check(p->object, v, &bad, &bad_len) == 0);
	}
	case PKZ_T_ARRAY:
		return v->type == PKZ_T_ARRAY && array_ok(p, v);
	case PKZ_T_NULL:
		return v->type == PKZ_T_NULL;
	case PKZ_T_NONE:
		/* No type the device models: the network checked it. */
		return true;
	default:
		return false;
	}
}

int pkz_schema_check(const struct pkz_schema *schema, const struct pkz_val *obj,
		     const char **bad, size_t *bad_len)
{
	struct pkz_iter it;
	struct pkz_val v;
	const char *k;
	size_t klen;
	int ret;

	*bad = "";
	*bad_len = 0;
	if (obj->type != PKZ_T_OBJECT || pkz_iter_init(&it, obj) < 0) {
		return -EINVAL;
	}
	if (schema == NULL) {
		return 0;
	}

	while ((ret = pkz_iter_next(&it, &k, &klen, &v)) > 0) {
		const struct pkz_schema_prop *p = pkz_schema_prop(schema, k, klen);

		if ((p == NULL && !schema->additional) || (p != NULL && !pkz_schema_prop_ok(p, &v))) {
			*bad = k;
			*bad_len = klen;
			return -EINVAL;
		}
	}
	if (ret < 0) {
		return ret;
	}

	for (size_t i = 0; i < schema->n_props; i++) {
		const struct pkz_schema_prop *p = &schema->props[i];

		if (p->required && pkz_obj_get(obj, p->name, &v) == -ENOENT) {
			*bad = p->name;
			*bad_len = strlen(p->name);
			return -EINVAL;
		}
	}
	return 0;
}

const struct pkz_schema_prop *pkz_schema_prop(const struct pkz_schema *s, const char *name,
					      size_t name_len)
{
	if (s == NULL) {
		return NULL;
	}
	for (size_t i = 0; i < s->n_props; i++) {
		if (strlen(s->props[i].name) == name_len &&
		    memcmp(s->props[i].name, name, name_len) == 0) {
			return &s->props[i];
		}
	}
	return NULL;
}

/*
 * Writer. With CONFIG_ZCBOR_CANONICAL a container's header is written for
 * CONTAINER_MAX members and shrunk to the real count when it closes.
 */
#define CONTAINER_MAX 1000

void pkz_writer_init(struct pkz_writer *w, uint8_t *buf, size_t size)
{
	zcbor_new_encode_state(w->zs, ARRAY_SIZE(w->zs), buf, size, 0);
	w->start = buf;
	w->ok = true;
}

bool pkz_writer_ok(const struct pkz_writer *w)
{
	return w->ok;
}

size_t pkz_writer_len(const struct pkz_writer *w)
{
	return w->zs[0].payload - w->start;
}

static bool wkey(struct pkz_writer *w, const char *key)
{
	if (!w->ok) {
		return false;
	}
	if (key != NULL && !zcbor_tstr_encode_ptr(w->zs, key, strlen(key))) {
		w->ok = false;
	}
	return w->ok;
}

static bool wdone(struct pkz_writer *w, bool ok)
{
	w->ok = w->ok && ok;
	return w->ok;
}

bool pkz_w_map_open(struct pkz_writer *w, const char *key)
{
	return wkey(w, key) && wdone(w, zcbor_map_start_encode(w->zs, CONTAINER_MAX));
}

bool pkz_w_map_close(struct pkz_writer *w)
{
	return w->ok && wdone(w, zcbor_map_end_encode(w->zs, CONTAINER_MAX));
}

bool pkz_w_arr_open(struct pkz_writer *w, const char *key)
{
	return wkey(w, key) && wdone(w, zcbor_list_start_encode(w->zs, CONTAINER_MAX));
}

bool pkz_w_arr_close(struct pkz_writer *w)
{
	return w->ok && wdone(w, zcbor_list_end_encode(w->zs, CONTAINER_MAX));
}

bool pkz_w_num(struct pkz_writer *w, const char *key, double v)
{
	if (!wkey(w, key)) {
		return false;
	}
	/* Integers within the exact range of a double go as CBOR integers. */
	if (v == floor(v) && fabs(v) <= 9007199254740992.0) {
		return wdone(w, zcbor_int64_put(w->zs, (int64_t)v));
	}
	if ((double)(float)v == v) {
		return wdone(w, zcbor_float32_put(w->zs, (float)v));
	}
	return wdone(w, zcbor_float64_put(w->zs, v));
}

bool pkz_w_int(struct pkz_writer *w, const char *key, int64_t v)
{
	return wkey(w, key) && wdone(w, zcbor_int64_put(w->zs, v));
}

bool pkz_w_bool(struct pkz_writer *w, const char *key, bool v)
{
	return wkey(w, key) && wdone(w, zcbor_bool_put(w->zs, v));
}

bool pkz_w_str(struct pkz_writer *w, const char *key, const char *s)
{
	return pkz_w_strn(w, key, s, strlen(s));
}

bool pkz_w_strn(struct pkz_writer *w, const char *key, const char *s, size_t len)
{
	return wkey(w, key) && wdone(w, zcbor_tstr_encode_ptr(w->zs, s, len));
}

bool pkz_w_null(struct pkz_writer *w, const char *key)
{
	return wkey(w, key) && wdone(w, zcbor_nil_put(w->zs, NULL));
}

bool pkz_w_val(struct pkz_writer *w, const char *key, const struct pkz_val *v)
{
	char buf[CONFIG_PKZ_SETTING_STR_MAX * 4 + 1];
	int n;

	switch (v->type) {
	case PKZ_T_NULL:
		return pkz_w_null(w, key);
	case PKZ_T_BOOL:
		return pkz_w_bool(w, key, v->b);
	case PKZ_T_INT:
		return pkz_w_int(w, key, v->i);
	case PKZ_T_NUMBER:
		return pkz_w_num(w, key, v->num);
	case PKZ_T_STRING:
		if (v->fmt == PKZ_FMT_CBOR) {
			return pkz_w_strn(w, key, v->str, v->len);
		}
		n = pkz_val_str(v, buf, sizeof(buf));
		return n >= 0 ? pkz_w_strn(w, key, buf, n) : wdone(w, false);
	case PKZ_T_OBJECT:
	case PKZ_T_ARRAY:
		/* Raw CBOR copies as is; JSON containers would need re-encoding. */
		if (v->fmt != PKZ_FMT_CBOR || !wkey(w, key) ||
		    w->zs[0].payload + v->len > w->zs[0].payload_end) {
			return wdone(w, false);
		}
		memcpy(w->zs[0].payload_mut, v->str, v->len);
		w->zs[0].payload_mut += v->len;
		w->zs[0].elem_count++;
		return true;
	default:
		return wdone(w, false);
	}
}
