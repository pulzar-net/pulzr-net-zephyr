/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/ztest.h>

#include "internal.h"
#include "pkz_manifest_gen.h"

static int echo_runs;
static int local_runs;

static enum pkz_reason test_echo(struct pkz_cmd *cmd, const struct pkz_val *params,
				 struct pkz_writer *data)
{
	double x;

	echo_runs++;
	zassert_ok(pkz_get_num(params, "x", &x));
	if (x == 7) {
		pkz_cmd_detail(cmd, "seven is %s", "busy");
		return PKZ_BUSY;
	}
	pkz_w_num(data, "x", x);
	pkz_w_str(data, "by", pkz_cmd_sub(cmd));
	pkz_w_int(data, "role", pkz_cmd_role(cmd));
	return PKZ_OK;
}

PKZ_COMMAND_DEFINE("test.echo", &pkz_schema_cmd_test_echo, test_echo);

static enum pkz_reason test_local(struct pkz_cmd *cmd, const struct pkz_val *params,
				  struct pkz_writer *data)
{
	local_runs++;
	return PKZ_OK;
}

PKZ_COMMAND_DEFINE("test.local", &pkz_schema_cmd_test_local, test_local);

ZTEST(sdk, test_gate)
{
	const struct pkz_command_def *echo = pkz_cmd_def("test.echo");
	const struct pkz_command_def *local = pkz_cmd_def("test.local");

	zassert_not_null(echo);
	zassert_equal(pkz_cmd_gate(echo, pkz_cmd_impl("test.echo"), true), PKZ_OK);
	zassert_equal(pkz_cmd_gate(echo, pkz_cmd_impl("test.echo"), false), PKZ_LOCAL_ONLY);
	zassert_equal(pkz_cmd_gate(local, pkz_cmd_impl("test.local"), true), PKZ_REMOTE_FALSE);
	zassert_equal(pkz_cmd_gate(local, pkz_cmd_impl("test.local"), false), PKZ_REMOTE_FALSE);
	zassert_equal(pkz_cmd_gate(NULL, NULL, true), PKZ_UNKNOWN, "not in the manifest");
	zassert_equal(pkz_cmd_gate(pkz_cmd_def("test.unimplemented"), NULL, true), PKZ_UNKNOWN,
		      "no handler");

	/* The package marks the built-in shell.exec remote: false. */
	zassert_false(pkz_cmd_def("shell.exec")->remote);
	/* Built-ins the package does not list keep their defaults. */
	zassert_true(pkz_cmd_def("settings.set")->remote);
	zassert_equal(pkz_cmd_gate(pkz_cmd_def("settings.set"), pkz_cmd_impl("settings.set"), false),
		      PKZ_LOCAL_ONLY);
	/* Renewal goes on while the remote switch is off. */
	zassert_equal(pkz_cmd_gate(pkz_cmd_def("cert.renew"), pkz_cmd_impl("cert.renew"), false),
		      PKZ_OK);
}

ZTEST(sdk, test_expiry)
{
	zassert_false(pkz_cmd_expired(false, 0, 0, 1000000), "no expiry property");
	zassert_true(pkz_cmd_expired(true, 0, 1000, 1000), "the broker counted it down to 0");
	zassert_false(pkz_cmd_expired(true, 30, 1000, 30999));
	zassert_true(pkz_cmd_expired(true, 30, 1000, 31000), "waited past its expiry");
}

/* Run a request and decode the answer. */
static struct pkz_val run(enum pkz_fmt fmt, const void *req, size_t len, bool remote_on,
			  struct pkz_cmd *cmd)
{
	static uint8_t answer[512];
	struct pkz_writer w;
	struct pkz_val doc, ans;

	zassert_ok(pkz_val_doc(&doc, fmt, req, len));
	strcpy(cmd->id, "00112233445566778899aabbccddeeff");
	pkz_writer_init(&w, answer, sizeof(answer));
	pkz_cmd_run(&doc, remote_on, cmd, &w);
	zassert_true(pkz_writer_ok(&w));
	zassert_ok(pkz_val_doc(&ans, PKZ_FMT_CBOR, answer, pkz_writer_len(&w)));
	return ans;
}

static void expect(const struct pkz_val *ans, const char *status, const char *reason)
{
	struct pkz_val v;

	zassert_ok(pkz_obj_get(ans, "status", &v));
	zassert_true(pkz_val_streq(&v, status), "status");
	if (reason != NULL) {
		zassert_ok(pkz_obj_get(ans, "reason", &v));
		zassert_true(pkz_val_streq(&v, reason), "reason %s", reason);
	} else {
		zassert_equal(pkz_obj_get(ans, "reason", &v), -ENOENT);
	}
}

#define RUN_JSON(s, remote, cmd) run(PKZ_FMT_JSON, s, strlen(s), remote, cmd)

ZTEST(sdk, test_run_ok)
{
	struct pkz_cmd cmd;
	struct pkz_val ans, data;
	char by[16];
	double d;

	echo_runs = 0;
	ans = RUN_JSON("{\"name\":\"test.echo\",\"params\":{\"x\":3},"
		       "\"by\":{\"sub\":\"u-1\",\"role\":\"operator\"}}", true, &cmd);
	expect(&ans, "ok", NULL);
	zassert_equal(echo_runs, 1);
	zassert_ok(pkz_obj_get(&ans, "data", &data));
	zassert_ok(pkz_get_num(&data, "x", &d));
	zassert_equal(d, 3);
	zassert_ok(pkz_get_num(&data, "role", &d));
	zassert_equal(d, PKZ_ROLE_OPERATOR);
	zassert_true(pkz_get_str(&data, "by", by, sizeof(by)) > 0);
	zassert_str_equal(by, "u-1");
}

ZTEST(sdk, test_run_cbor_request)
{
	/* {"name": "test.echo", "params": {"x": 2}} */
	static const uint8_t req[] = {
		0xa2, 0x64, 'n', 'a', 'm', 'e', 0x69, 't', 'e', 's', 't', '.', 'e', 'c', 'h', 'o',
		0x66, 'p', 'a', 'r', 'a', 'm', 's', 0xa1, 0x61, 'x', 0x02,
	};
	struct pkz_cmd cmd;
	struct pkz_val ans = run(PKZ_FMT_CBOR, req, sizeof(req), true, &cmd);

	expect(&ans, "ok", NULL);
}

ZTEST(sdk, test_refusals_come_before_the_handler)
{
	struct pkz_cmd cmd;
	struct pkz_val ans;

	echo_runs = 0;
	local_runs = 0;
	ans = RUN_JSON("{\"name\":\"test.local\",\"params\":{}}", true, &cmd);
	expect(&ans, "refused", "remote_false");
	ans = RUN_JSON("{\"name\":\"test.echo\",\"params\":{\"x\":1}}", false, &cmd);
	expect(&ans, "refused", "local_only");
	ans = RUN_JSON("{\"name\":\"no.such\"}", true, &cmd);
	expect(&ans, "refused", "unknown");
	ans = RUN_JSON("{\"name\":\"test.echo\",\"params\":{\"x\":99}}", true, &cmd);
	expect(&ans, "refused", "invalid");
	zassert_str_equal(cmd.detail, "x");
	ans = RUN_JSON("{\"params\":{}}", true, &cmd);
	expect(&ans, "refused", "invalid");
	zassert_equal(echo_runs, 0, "the handler never ran");
	zassert_equal(local_runs, 0, "the handler never ran");
}

ZTEST(sdk, test_handler_failure)
{
	struct pkz_cmd cmd;
	struct pkz_val ans, v;

	ans = RUN_JSON("{\"name\":\"test.echo\",\"params\":{\"x\":7}}", true, &cmd);
	expect(&ans, "failed", "busy");
	zassert_ok(pkz_obj_get(&ans, "detail", &v));
	zassert_true(pkz_val_streq(&v, "seven is busy"));
	zassert_equal(pkz_obj_get(&ans, "data", &v), -ENOENT, "no data with a failure");
}

ZTEST(sdk, test_settings_set_command)
{
	struct pkz_cmd cmd;
	struct pkz_val ans, data, values, v;
	double d;

	ans = RUN_JSON("{\"name\":\"settings.set\",\"params\":{\"values\":{\"band.t\":6}}}", true,
		       &cmd);
	expect(&ans, "ok", NULL);
	zassert_ok(pkz_obj_get(&ans, "data", &data));
	zassert_ok(pkz_obj_get(&data, "values", &values));
	zassert_ok(pkz_get_num(&values, "band.t", &d));
	zassert_equal(d, 6);
	zassert_ok(pkz_obj_get(&data, "by", &v));
	zassert_true(pkz_val_streq(&v, "00112233445566778899aabbccddeeff"), "by is the request id");

	ans = RUN_JSON("{\"name\":\"settings.set\",\"params\":{\"values\":{\"band.t\":60}}}", true,
		       &cmd);
	expect(&ans, "refused", "invalid");
	zassert_ok(pkz_obj_get(&ans, "detail", &v));
	zassert_true(pkz_val_streq(&v, "band.t"));
}
