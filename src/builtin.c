/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/* The built-in commands every device takes (protocol section 5), but ota.offer (ota.c). */

#include <errno.h>
#include <string.h>

#include <zephyr/logging/log.h>

#include "internal.h"

#ifdef CONFIG_PKZ_SHELL_EXEC
#include <zephyr/shell/shell.h>
#include <zephyr/shell/shell_dummy.h>
#endif

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

static const struct pkz_schema_prop settings_set_props[] = {
	{ .name = "values", .type = PKZ_T_OBJECT, .required = true },
};
static const struct pkz_schema settings_set_schema = {
	.props = settings_set_props,
	.n_props = ARRAY_SIZE(settings_set_props),
};

static enum pkz_reason settings_set(struct pkz_cmd *cmd, const struct pkz_val *params,
				    struct pkz_writer *data)
{
	struct pkz_val values;
	int ret;

	(void)pkz_obj_get(params, "values", &values);
	ret = pkz_cfg_apply(&values, pkz_cmd_id(cmd), cmd->detail, sizeof(cmd->detail));
	if (ret == -EINVAL) {
		return PKZ_INVALID;
	}
	if (ret < 0) {
		pkz_cmd_detail(cmd, "not kept: %d", ret);
		return PKZ_ERROR;
	}
	pkz_cfg_members(data);
	return PKZ_OK;
}

PKZ_COMMAND_DEFINE("settings.set", &settings_set_schema, settings_set);

static const struct pkz_schema empty_schema = {0};

static enum pkz_reason cert_renew(struct pkz_cmd *cmd, const struct pkz_val *params,
				  struct pkz_writer *data)
{
	static char csr[1024];
	int ret;

	ARG_UNUSED(params);
	/* A fresh key in the other slot; the current pair stays until the new one works. */
	ret = pkz_csr(pkz_creds.key_slot ^ 1, csr, sizeof(csr));
	if (ret < 0) {
		pkz_cmd_detail(cmd, "CSR: %d", ret);
		return PKZ_ERROR;
	}
	pkz_w_str(data, "csr", csr);
	return PKZ_OK;
}

PKZ_COMMAND_DEFINE("cert.renew", &empty_schema, cert_renew);

static const struct pkz_schema_prop cert_install_props[] = {
	{ .name = "certificate", .type = PKZ_T_STRING, .required = true },
};
static const struct pkz_schema cert_install_schema = {
	.props = cert_install_props,
	.n_props = ARRAY_SIZE(cert_install_props),
};

static enum pkz_reason cert_install(struct pkz_cmd *cmd, const struct pkz_val *params,
				    struct pkz_writer *data)
{
	static char cert[2048];
	int ret;

	ARG_UNUSED(data);
	if (pkz_get_str(params, "certificate", cert, sizeof(cert)) < 0) {
		pkz_cmd_detail(cmd, "certificate");
		return PKZ_INVALID;
	}
	ret = pkz_creds_set_trial(cert);
	if (ret < 0) {
		pkz_cmd_detail(cmd, "not kept: %d", ret);
		return PKZ_ERROR;
	}
	/* Reconnect with it once this answer is out; a refusal reverts to the old one. */
	pkz_signal(PKZ_F_RECONNECT);
	return PKZ_OK;
}

PKZ_COMMAND_DEFINE("cert.install", &cert_install_schema, cert_install);

#ifdef CONFIG_PKZ_SHELL_EXEC
static const struct pkz_schema_prop shell_exec_props[] = {
	{ .name = "line", .type = PKZ_T_STRING, .required = true, .max_len = 255 },
};
static const struct pkz_schema shell_exec_schema = {
	.props = shell_exec_props,
	.n_props = ARRAY_SIZE(shell_exec_props),
};

static enum pkz_reason shell_exec(struct pkz_cmd *cmd, const struct pkz_val *params,
				  struct pkz_writer *data)
{
	const struct shell *sh = shell_backend_dummy_get_ptr();
	char line[256];
	const char *out;
	size_t len;
	int code;

	if (pkz_get_str(params, "line", line, sizeof(line)) < 0) {
		pkz_cmd_detail(cmd, "line");
		return PKZ_INVALID;
	}
	shell_backend_dummy_clear_output(sh);
	code = shell_execute_cmd(sh, line);
	out = shell_backend_dummy_get_output(sh, &len);
	pkz_w_strn(data, "output", out, MIN(len, CONFIG_PKZ_SHELL_EXEC_OUTPUT_MAX));
	pkz_w_int(data, "code", code);
	return PKZ_OK;
}

PKZ_COMMAND_DEFINE("shell.exec", &shell_exec_schema, shell_exec);
#endif

/* The device's own WireGuard is a later step; until then the tunnel does not exist. */
static enum pkz_reason tunnel(struct pkz_cmd *cmd, const struct pkz_val *params,
			      struct pkz_writer *data)
{
	ARG_UNUSED(params);
	ARG_UNUSED(data);
	pkz_cmd_detail(cmd, "no tunnel on this device yet");
	return PKZ_UNKNOWN;
}

PKZ_COMMAND_DEFINE("tunnel.open", NULL, tunnel);

static enum pkz_reason tunnel_close(struct pkz_cmd *cmd, const struct pkz_val *params,
				    struct pkz_writer *data)
{
	return tunnel(cmd, params, data);
}

PKZ_COMMAND_DEFINE("tunnel.close", NULL, tunnel_close);
