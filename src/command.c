/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/logging/log.h>

#include "internal.h"

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

/*
 * The rules for built-ins a package's commands.json does not list. A package
 * may list one to change it, such as shell.exec with remote: false. Renewal
 * is exempt from the remote switch: a device switched to local for longer
 * than its certificate's last month would otherwise lose the network.
 */
static const struct pkz_command_def builtin_defs[] = {
	{ .name = "settings.set", .role = PKZ_ROLE_OPERATOR, .remote = true, .expiry_s = 30 },
	{ .name = "ota.offer", .role = PKZ_ROLE_OWNER, .remote = true, .expiry_s = 30 },
	{ .name = "cert.renew", .role = PKZ_ROLE_OWNER, .remote = true, .expiry_s = 30 },
	{ .name = "cert.install", .role = PKZ_ROLE_OWNER, .remote = true, .expiry_s = 30 },
	{ .name = "shell.exec", .role = PKZ_ROLE_ADMIN, .remote = true, .expiry_s = 30 },
	{ .name = "tunnel.open", .role = PKZ_ROLE_OWNER, .remote = true, .expiry_s = 30 },
	{ .name = "tunnel.close", .role = PKZ_ROLE_OWNER, .remote = true, .expiry_s = 30 },
};

static bool switch_exempt(const char *name)
{
	return strcmp(name, "cert.renew") == 0 || strcmp(name, "cert.install") == 0;
}

const struct pkz_command_def *pkz_cmd_def(const char *name)
{
	const struct pkz_command_def *def = pkz_manifest_command(&pkz_manifest, name);

	if (def != NULL) {
		return def;
	}
	for (size_t i = 0; i < ARRAY_SIZE(builtin_defs); i++) {
		if (strcmp(builtin_defs[i].name, name) == 0) {
			return &builtin_defs[i];
		}
	}
	return NULL;
}

const struct pkz_command *pkz_cmd_impl(const char *name)
{
	STRUCT_SECTION_FOREACH(pkz_command, c) {
		if (strcmp(c->name, name) == 0) {
			return c;
		}
	}
	return NULL;
}

enum pkz_reason pkz_cmd_gate(const struct pkz_command_def *def, const struct pkz_command *impl,
			     bool remote_on)
{
	if (def == NULL) {
		return PKZ_UNKNOWN;
	}
	/* Before the handler check: a device may do a remote: false command only in its own UI. */
	if (!def->remote) {
		return PKZ_REMOTE_FALSE;
	}
	if (impl == NULL) {
		return PKZ_UNKNOWN;
	}
	if (!remote_on && !switch_exempt(def->name)) {
		return PKZ_LOCAL_ONLY;
	}
	return PKZ_OK;
}

bool pkz_cmd_expired(bool has_expiry, uint32_t remaining_s, int64_t arrived_ms, int64_t now_ms)
{
	if (!has_expiry) {
		return false;
	}
	/* The broker counts the expiry down while it holds a message. */
	return remaining_s == 0 || now_ms - arrived_ms >= (int64_t)remaining_s * 1000;
}

enum pkz_role pkz_role_parse(const struct pkz_val *v)
{
	static const char *const names[] = {
		[PKZ_ROLE_VIEWER] = "viewer",
		[PKZ_ROLE_OPERATOR] = "operator",
		[PKZ_ROLE_OWNER] = "owner",
		[PKZ_ROLE_ADMIN] = "admin",
	};

	for (size_t i = PKZ_ROLE_VIEWER; i < ARRAY_SIZE(names); i++) {
		if (pkz_val_streq(v, names[i])) {
			return i;
		}
	}
	return PKZ_ROLE_NONE;
}

const char *pkz_cmd_name(const struct pkz_cmd *cmd)
{
	return cmd->name;
}

enum pkz_role pkz_cmd_role(const struct pkz_cmd *cmd)
{
	return cmd->role;
}

const char *pkz_cmd_sub(const struct pkz_cmd *cmd)
{
	return cmd->sub;
}

const char *pkz_cmd_id(const struct pkz_cmd *cmd)
{
	return cmd->id;
}

void pkz_cmd_detail(struct pkz_cmd *cmd, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(cmd->detail, sizeof(cmd->detail), fmt, ap);
	va_end(ap);
}

static const char *const reason_names[] = {
	[PKZ_LOCAL_ONLY] = "local_only",
	[PKZ_REMOTE_FALSE] = "remote_false",
	[PKZ_UNKNOWN] = "unknown",
	[PKZ_INVALID] = "invalid",
	[PKZ_BUSY] = "busy",
	[PKZ_ERROR] = "error",
};

/* Not run at all is "refused"; tried and could not is "failed". */
static bool reason_refused(enum pkz_reason r)
{
	return r == PKZ_LOCAL_ONLY || r == PKZ_REMOTE_FALSE || r == PKZ_UNKNOWN ||
	       r == PKZ_INVALID;
}

void pkz_cmd_run(const struct pkz_val *req, bool remote_on, struct pkz_cmd *cmd,
		 struct pkz_writer *w)
{
	const struct pkz_command_def *def;
	const struct pkz_command *impl;
	struct pkz_val name, params, by, v;
	enum pkz_reason reason = PKZ_OK;
	struct pkz_writer data;
	/* Only the SDK thread runs commands. */
	static uint8_t data_buf[CONFIG_PKZ_MSG_BUF_SIZE / 2];
	const char *bad;
	size_t bad_len;

	cmd->name = "";
	cmd->role = PKZ_ROLE_NONE;
	cmd->sub[0] = '\0';
	cmd->detail[0] = '\0';
	pkz_writer_init(&data, data_buf, sizeof(data_buf));

	if (pkz_obj_get(req, "name", &name) < 0 ||
	    pkz_val_str(&name, cmd->name_buf, sizeof(cmd->name_buf)) < 0) {
		reason = PKZ_INVALID;
		pkz_cmd_detail(cmd, "no name");
		goto answer;
	}
	cmd->name = cmd->name_buf;
	if (pkz_obj_get(req, "by", &by) == 0) {
		if (pkz_obj_get(&by, "role", &v) == 0) {
			cmd->role = pkz_role_parse(&v);
		}
		(void)pkz_get_str(&by, "sub", cmd->sub, sizeof(cmd->sub));
	}

	def = pkz_cmd_def(cmd->name);
	impl = pkz_cmd_impl(cmd->name);
	reason = pkz_cmd_gate(def, impl, remote_on);
	if (reason != PKZ_OK) {
		goto answer;
	}

	if (pkz_obj_get(req, "params", &params) < 0) {
		/* Missing params is an empty object. */
		static const uint8_t empty_map[] = { 0xa0 };

		pkz_val_doc(&params, PKZ_FMT_CBOR, empty_map, sizeof(empty_map));
	}
	if (pkz_schema_check(impl->params, &params, &bad, &bad_len) < 0) {
		reason = PKZ_INVALID;
		pkz_cmd_detail(cmd, "%.*s", (int)bad_len, bad);
		goto answer;
	}

	/* The handler writes into its own map so a failure can drop what it wrote. */
	pkz_w_map_open(&data, NULL);
	reason = impl->handler(cmd, &params, &data);
	pkz_w_map_close(&data);
	if (reason == PKZ_OK && !pkz_writer_ok(&data)) {
		reason = PKZ_ERROR;
		pkz_cmd_detail(cmd, "answer too large");
	}

answer:
	pkz_w_map_open(w, NULL);
	if (reason == PKZ_OK) {
		struct pkz_val d;

		pkz_w_str(w, "status", "ok");
		pkz_val_doc(&d, PKZ_FMT_CBOR, data_buf, pkz_writer_len(&data));
		pkz_w_val(w, "data", &d);
	} else {
		pkz_w_str(w, "status", reason_refused(reason) ? "refused" : "failed");
		pkz_w_str(w, "reason", reason_names[reason]);
		if (cmd->detail[0] != '\0') {
			pkz_w_str(w, "detail", cmd->detail);
		}
	}
	pkz_w_map_close(w);
	LOG_INF("command %s: %s", cmd->name, reason == PKZ_OK ? "ok" : reason_names[reason]);
}
