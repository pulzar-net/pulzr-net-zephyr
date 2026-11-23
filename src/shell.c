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

#if defined(CONFIG_PKZ_MODBUS_BRIDGE)
/* pkz modbus scan <iface> [first] [last]: what answers, as it answers */
static int cmd_modbus_scan(const struct shell *sh, size_t argc, char **argv)
{
	static struct pkz_modbus_scan st;
	unsigned long first = argc > 2 ? strtoul(argv[2], NULL, 10) : 1;
	unsigned long last = argc > 3 ? strtoul(argv[3], NULL, 10) : 247;
	struct pkz_modbus_scan_req req = {
		.iface = argv[1],
		.first = MIN(first, 255),
		.last = MIN(last, 255),
	};
	int shown = 0;
	int ret = pkz_modbus_scan(&req);

	if (ret < 0) {
		shell_error(sh, "%s", ret == -EBUSY    ? "a scan is running"
				      : ret == -ENODEV ? "no such Modbus interface"
						       : "addresses are 1-247, first <= last");
		return ret;
	}
	shell_print(sh, "asking %s %u-%u, holding registers 0-1", req.iface, req.first, req.last);
	do {
		k_msleep(500);
		pkz_modbus_scan_status(&st);
		for (; shown < st.n_hits; shown++) {
			const struct pkz_modbus_hit *h = &st.hits[shown];

			if (h->err == 0) {
				shell_print(sh, "%3u  %5u %5u", h->unit, h->regs[0], h->regs[1]);
			} else {
				shell_print(sh, "%3u  %s %d", h->unit,
					    h->err > 0 ? "exception" : "garbled reply (CRC)", h->err);
			}
		}
	} while (st.running);
	shell_print(sh, "%u answered, %u silent", st.n_hits + st.dropped, st.timeouts);
	return 0;
}

SHELL_STATIC_SUBCMD_SET_CREATE(pkz_modbus_cmds,
	SHELL_CMD_ARG(scan, NULL, "Ask every address: pkz modbus scan <iface> [first] [last]",
		      cmd_modbus_scan, 2, 2),
	SHELL_SUBCMD_SET_END);
#define PKZ_MODBUS_CMD SHELL_CMD(modbus, &pkz_modbus_cmds, "Modbus bridge", NULL),
#else
#define PKZ_MODBUS_CMD
#endif

SHELL_STATIC_SUBCMD_SET_CREATE(pkz_cmds,
	SHELL_CMD_ARG(status, NULL, "Session, store and clock", cmd_status, 1, 0),
	SHELL_CMD_ARG(enroll, NULL, "Enroll with a code: pkz enroll <code>", cmd_enroll, 2, 0),
	SHELL_CMD_ARG(send, NULL, "Report a reading now: pkz send <field> <value>", cmd_send, 3,
		      0),
	PKZ_MODBUS_CMD
	SHELL_SUBCMD_SET_END);

SHELL_CMD_REGISTER(pkz, &pkz_cmds, "Parkeze Net", NULL);
