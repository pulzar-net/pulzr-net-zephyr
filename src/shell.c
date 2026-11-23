/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdlib.h>

#include <zephyr/shell/shell.h>

#include "internal.h"

static int cmd_status(const struct shell *sh, size_t argc, char **argv)
{
	struct pkz_status st;

	pkz_status_get(&st);
	shell_print(sh, "enrolled:  %s%s%s", st.enrolled ? "yes (" : "no", st.eui,
		    st.enrolled ? ")" : "");
	shell_print(sh, "network:   %s", st.net_up ? "up" : "down");
	shell_print(sh, "session:   %s (%u connects)", st.connected ? "up" : "down",
		    st.reconnects);
	shell_print(sh, "clock:     %s", st.time_set ? "set" : "not set");
	shell_print(sh, "remote:    %s", st.remote ? "on" : "off (local only)");
	shell_print(sh, "seq:       %u", st.seq);
	shell_print(sh, "store:     %u to send, %u dropped", st.store_pending, st.store_dropped);
	shell_print(sh, "package:   %s", pkz_manifest.package);
	if (st.last_error != 0) {
		shell_print(sh, "last error: %d", st.last_error);
	}
#if defined(CONFIG_PKZ_MODBUS_BRIDGE)
	pkz_mb_shell(sh);
#endif
	return 0;
}

static int cmd_enroll(const struct shell *sh, size_t argc, char **argv)
{
	int ret = pkz_enroll(argv[1]);

	switch (ret) {
	case 0:
		shell_print(sh, "enrolled as %s", pkz_eui());
		break;
	case -EALREADY:
		shell_error(sh, "already enrolled as %s", pkz_eui());
		break;
	case -ENOENT:
		shell_error(sh, "unknown or used code");
		break;
	case -ETIMEDOUT:
		shell_error(sh, "the code expired");
		break;
	case -EEXIST:
		shell_error(sh, "this device belongs to another organization");
		break;
	default:
		shell_error(sh, "enrollment failed: %d", ret);
		break;
	}
	return ret;
}

static int cmd_send(const struct shell *sh, size_t argc, char **argv)
{
	char *end;
	double v = strtod(argv[2], &end);
	int ret;

	if (*end != '\0') {
		shell_error(sh, "not a number: %s", argv[2]);
		return -EINVAL;
	}
	ret = pkz_report(argv[1], v);
	if (ret < 0) {
		shell_error(sh, "no field %s in the manifest", argv[1]);
		return ret;
	}
	pkz_flush();
	return 0;
}

SHELL_STATIC_SUBCMD_SET_CREATE(pkz_cmds,
	SHELL_CMD_ARG(status, NULL, "Session, store and clock", cmd_status, 1, 0),
	SHELL_CMD_ARG(enroll, NULL, "Enroll with a code: pkz enroll <code>", cmd_enroll, 2, 0),
	SHELL_CMD_ARG(send, NULL, "Report a reading now: pkz send <field> <value>", cmd_send, 3,
		      0),
	SHELL_SUBCMD_SET_END);

SHELL_CMD_REGISTER(pkz, &pkz_cmds, "Parkeze Net", NULL);
