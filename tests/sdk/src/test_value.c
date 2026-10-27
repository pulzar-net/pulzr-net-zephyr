/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/ztest.h>

#include "internal.h"
#include "pkz_manifest_gen.h"

static const char json_doc[] =
	"{ \"name\": \"mode.set\", \"n\": -12, \"f\": 2.5e1, \"b\": true, \"z\": null,"
	"  \"s\": \"a\\\"b\\u00e9\\n\", \"o\": { \"x\": [1, {\"y\": 2}], \"k\": \"v\" } }";

/* The same document in CBOR, with 25.0 as a half float to read that too. */
static const uint8_t cbor_doc[] = {
	0xa7, 0x64, 'n', 'a', 'm', 'e', 0x68, 'm', 'o', 'd', 'e', '.', 's', 'e', 't',
	0x61, 'n', 0x2b,
	0x61, 'f', 0xf9, 0x4e, 0x40,
	0x61, 'b', 0xf5,
	0x61, 'z', 0xf6,
	0x61, 's', 0x66, 'a', '"', 'b', 0xc3, 0xa9, '\n',
	0x61, 'o', 0xa2, 0x61, 'x', 0x82, 0x01, 0xa1, 0x61, 'y', 0x02, 0x61, 'k', 0x61, 'v',
};

static void check_doc(enum pkz_fmt fmt, const void *buf, size_t len)
{
	struct pkz_val doc, v, o;
	char s[16];
	double d;
	bool b;

	zassert_ok(pkz_val_doc(&doc, fmt, buf, len));
	zassert_ok(pkz_obj_get(&doc, "name", &v));
	zassert_true(pkz_val_streq(&v, "mode.set"));
	zassert_ok(pkz_get_num(&doc, "n", &d));
	zassert_equal(d, -12.0);
	zassert_ok(pkz_get_num(&doc, "f", &d));
	zassert_equal(d, 25.0);
	zassert_ok(pkz_get_bool(&doc, "b", &b));
	zassert_true(b);
	zassert_ok(pkz_obj_get(&doc, "z", &v));
	zassert_equal(v.type, PKZ_T_NULL);
	zassert_equal(pkz_get_str(&doc, "s", s, sizeof(s)), 6);
	zassert_str_equal(s, "a\"b\xc3\xa9\n", "unescaped");
	zassert_ok(pkz_obj_get(&doc, "s", &v));
	zassert_true(pkz_val_streq(&v, "a\"b\xc3\xa9\n"));

	zassert_ok(pkz_obj_get(&doc, "o", &o));
	zassert_equal(o.type, PKZ_T_OBJECT);
	zassert_ok(pkz_obj_get(&o, "x", &v));
	zassert_equal(v.type, PKZ_T_ARRAY);
	zassert_equal(pkz_get_str(&o, "k", s, sizeof(s)), 1);
	zassert_str_equal(s, "v");
	zassert_equal(pkz_obj_get(&doc, "missing", &v), -ENOENT);
	zassert_equal(pkz_get_bool(&doc, "n", &b), -EINVAL, "wrong type");
}

ZTEST(sdk, test_read_json)
{
	check_doc(PKZ_FMT_JSON, json_doc, strlen(json_doc));
}

ZTEST(sdk, test_read_cbor)
{
	check_doc(PKZ_FMT_CBOR, cbor_doc, sizeof(cbor_doc));
}

ZTEST(sdk, test_not_an_object)
{
	struct pkz_val doc;
	static const uint8_t arr[] = { 0x80 };

	zassert_equal(pkz_val_doc(&doc, PKZ_FMT_JSON, "[1]", 3), -EINVAL);
	zassert_equal(pkz_val_doc(&doc, PKZ_FMT_CBOR, arr, 1), -EINVAL);
}

static int check(const char *json, const char **bad, size_t *bad_len)
{
	struct pkz_val doc;

	zassert_ok(pkz_val_doc(&doc, PKZ_FMT_JSON, json, strlen(json)));
	return pkz_schema_check(&pkz_schema_cmd_test_echo, &doc, bad, bad_len);
}

ZTEST(sdk, test_schema)
{
	const char *bad;
	size_t n;

	zassert_ok(check("{\"x\": 3}", &bad, &n));
	zassert_ok(check("{\"x\": 10, \"s\": \"b\"}", &bad, &n));
	zassert_ok(check("{\"x\": 4.0}", &bad, &n), "an integral number is an integer");

	zassert_equal(check("{}", &bad, &n), -EINVAL, "x is required");
	zassert_mem_equal(bad, "x", n);
	zassert_equal(check("{\"x\": 11}", &bad, &n), -EINVAL, "above the maximum");
	zassert_equal(check("{\"x\": -1}", &bad, &n), -EINVAL, "below the minimum");
	zassert_equal(check("{\"x\": 2.5}", &bad, &n), -EINVAL, "not an integer");
	zassert_equal(check("{\"x\": \"3\"}", &bad, &n), -EINVAL, "a string");
	zassert_equal(check("{\"x\": 1, \"s\": \"c\"}", &bad, &n), -EINVAL, "not in the enum");
	zassert_mem_equal(bad, "s", n);
	zassert_equal(check("{\"x\": 1, \"extra\": 1}", &bad, &n), -EINVAL,
		      "additionalProperties false");
	zassert_mem_equal(bad, "extra", n);
}

ZTEST(sdk, test_settings_apply_is_all_or_nothing)
{
	static const char good[] = "{\"band.t\": 3.5, \"mode\": \"cycled\", \"on\": true}";
	static const char mixed[] = "{\"band.t\": 4, \"count\": -1, \"nope\": 1}";
	struct pkz_val doc, v, values;
	struct pkz_writer w;
	uint8_t buf[256];
	char bad[64];
	char s[16];
	double d;
	bool b;

	zassert_ok(pkz_setting_num("band.t", &d));
	zassert_equal(d, 2.0, "the schema's default before anything is set");
	zassert_equal(pkz_setting_num("count", &d), -ENODATA, "no value and no default");

	zassert_ok(pkz_val_doc(&doc, PKZ_FMT_JSON, good, strlen(good)));
	zassert_ok(pkz_cfg_apply(&doc, "0011", bad, sizeof(bad)));
	zassert_ok(pkz_setting_num("band.t", &d));
	zassert_equal(d, 3.5);
	zassert_ok(pkz_setting_str("mode", s, sizeof(s)));
	zassert_str_equal(s, "cycled");
	zassert_ok(pkz_setting_bool("on", &b));
	zassert_true(b);

	zassert_ok(pkz_val_doc(&doc, PKZ_FMT_JSON, mixed, strlen(mixed)));
	zassert_equal(pkz_cfg_apply(&doc, "0022", bad, sizeof(bad)), -EINVAL);
	zassert_str_equal(bad, "count,nope");
	zassert_ok(pkz_setting_num("band.t", &d));
	zassert_equal(d, 3.5, "nothing taken when one key is refused");

	zassert_equal(pkz_setting_set_num("band.t", 9), -EINVAL, "above the maximum");
	zassert_ok(pkz_setting_set_num("count", 4));

	pkz_writer_init(&w, buf, sizeof(buf));
	zassert_ok(pkz_cfg_encode(&w));
	zassert_ok(pkz_val_doc(&doc, PKZ_FMT_CBOR, buf, pkz_writer_len(&w)));
	zassert_ok(pkz_obj_get(&doc, "by", &v));
	zassert_true(pkz_val_streq(&v, "local"));
	zassert_ok(pkz_obj_get(&doc, "values", &values));
	zassert_ok(pkz_get_num(&values, "band.t", &d));
	zassert_equal(d, 3.5);
	zassert_ok(pkz_get_num(&values, "count", &d));
	zassert_equal(d, 4);
	zassert_equal(pkz_get_str(&values, "mode", s, sizeof(s)), 6);
	zassert_str_equal(s, "cycled");
}
