/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Reading and writing protocol documents.
 *
 * The network may send a document as JSON or CBOR with the same structure, so
 * a command's params arrive as a @ref pkz_val that reads either way. Answers
 * are written as CBOR through a @ref pkz_writer.
 */

#ifndef PARKEZE_PKZ_VALUE_H_
#define PARKEZE_PKZ_VALUE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zcbor_common.h>
#include <zephyr/data/json.h>
#include <parkeze/pkz_manifest.h>

#ifdef __cplusplus
extern "C" {
#endif

/** How a document was encoded. */
enum pkz_fmt {
	PKZ_FMT_JSON,
	PKZ_FMT_CBOR,
};

/** A decoded value. Strings and containers point into the document. */
struct pkz_val {
	enum pkz_type type;
	enum pkz_fmt fmt;
	bool b;
	/** PKZ_T_INT, and PKZ_T_NUMBER when it is integral. */
	int64_t i;
	/** PKZ_T_INT and PKZ_T_NUMBER. */
	double num;
	/**
	 * PKZ_T_STRING: the text, still escaped if JSON (copy it out with
	 * pkz_val_str()). PKZ_T_OBJECT and PKZ_T_ARRAY: the encoded span.
	 */
	const char *str;
	size_t len;
};

/** Walks an object's members or an array's items. */
struct pkz_iter {
	enum pkz_fmt fmt;
	bool array;
	size_t index;
	union {
		struct json_obj json;
		struct {
			const char *pos;
			const char *end;
		} jarr;
		zcbor_state_t cbor[3];
	};
};

/** Wrap a whole document. Returns -EINVAL if it is not an object. */
int pkz_val_doc(struct pkz_val *out, enum pkz_fmt fmt, const void *buf, size_t len);

/** Start walking an object or an array. */
int pkz_iter_init(struct pkz_iter *it, const struct pkz_val *v);

/**
 * The next member or item. Returns 1 with one, 0 at the end, negative on
 * malformed input. An object member's key is not NUL-terminated; an array
 * item's key is NULL and @p key_len is its index.
 */
int pkz_iter_next(struct pkz_iter *it, const char **key, size_t *key_len, struct pkz_val *val);

/** Find a member by key. Returns -ENOENT if there is none. */
int pkz_obj_get(const struct pkz_val *obj, const char *key, struct pkz_val *out);

/** Copy a string out, unescaped and NUL-terminated. -ENOSPC if it does not fit. */
int pkz_val_str(const struct pkz_val *v, char *buf, size_t size);

/** Whether a string value equals @p s. */
bool pkz_val_streq(const struct pkz_val *v, const char *s);

/** A member as a number (integers too). -ENOENT missing, -EINVAL another type. */
int pkz_get_num(const struct pkz_val *obj, const char *key, double *out);

/** A member as a boolean. */
int pkz_get_bool(const struct pkz_val *obj, const char *key, bool *out);

/** A member as a string, copied out like pkz_val_str(). */
int pkz_get_str(const struct pkz_val *obj, const char *key, char *buf, size_t size);

/**
 * Check an object against a schema: required members, types, enums,
 * bounds, and unexpected members. On failure, @p bad names the first member
 * that failed (or is "" for the object itself).
 */
int pkz_schema_check(const struct pkz_schema *schema, const struct pkz_val *obj,
		     const char **bad, size_t *bad_len);

/** Check one value against one property. */
bool pkz_schema_prop_ok(const struct pkz_schema_prop *p, const struct pkz_val *v);

#define PKZ_WRITER_DEPTH 6

/**
 * Writes CBOR. Errors are sticky: after one failure every call returns false
 * and pkz_writer_ok() says so, so a handler can write freely and check once.
 * Keys are NULL inside arrays and at the top level.
 */
struct pkz_writer {
	zcbor_state_t zs[PKZ_WRITER_DEPTH + 2];
	uint8_t *start;
	bool ok;
};

void pkz_writer_init(struct pkz_writer *w, uint8_t *buf, size_t size);
bool pkz_writer_ok(const struct pkz_writer *w);
size_t pkz_writer_len(const struct pkz_writer *w);

bool pkz_w_map_open(struct pkz_writer *w, const char *key);
bool pkz_w_map_close(struct pkz_writer *w);
bool pkz_w_arr_open(struct pkz_writer *w, const char *key);
bool pkz_w_arr_close(struct pkz_writer *w);
/** A number: written as an integer when it is one, else the narrowest exact float. */
bool pkz_w_num(struct pkz_writer *w, const char *key, double v);
bool pkz_w_int(struct pkz_writer *w, const char *key, int64_t v);
bool pkz_w_bool(struct pkz_writer *w, const char *key, bool v);
bool pkz_w_str(struct pkz_writer *w, const char *key, const char *s);
bool pkz_w_strn(struct pkz_writer *w, const char *key, const char *s, size_t len);
bool pkz_w_null(struct pkz_writer *w, const char *key);
/** Copy a decoded value (scalars, and containers from CBOR documents). */
bool pkz_w_val(struct pkz_writer *w, const char *key, const struct pkz_val *v);

#ifdef __cplusplus
}
#endif

#endif /* PARKEZE_PKZ_VALUE_H_ */
