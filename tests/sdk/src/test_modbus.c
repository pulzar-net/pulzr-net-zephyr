/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The Modbus bridge against Zephyr's own Modbus server: RTU over two emulated
 * UARTs wired to each other, and Modbus TCP on loopback through a raw ADU
 * server. What the bridge says is read back out of the store, as the session
 * would publish it.
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include <zephyr/drivers/serial/uart_emul.h>
#include <zephyr/modbus/modbus.h>
#include <zephyr/net/socket.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/clock.h>
#include <zephyr/ztest.h>

#include "internal.h"

#define EUI  "70b3d50000000abc"
#define UNIT 17
#define TCP_PORT 5502

/*
 * uart-emul takes its children for emulators and links each child's device;
 * a Modbus serial node has none, so give each an empty one (it finds no
 * emulator by that name and goes on).
 */
DEVICE_DT_DEFINE(DT_NODELABEL(mb0), NULL, NULL, NULL, NULL, POST_KERNEL, 99, NULL);
DEVICE_DT_DEFINE(DT_NODELABEL(mb1), NULL, NULL, NULL, NULL, POST_KERNEL, 99, NULL);

static const struct device *const uart0 = DEVICE_DT_GET(DT_NODELABEL(mb_uart0));
static const struct device *const uart1 = DEVICE_DT_GET(DT_NODELABEL(mb_uart1));

/* The device behind the bus: four input registers, a holding register, a coil. */
static uint16_t inputs[4];
static uint16_t holding[2];
static bool coil;

static int input_rd(uint16_t addr, uint16_t *reg)
{
	if (addr >= ARRAY_SIZE(inputs)) {
		return MODBUS_EXC_ILLEGAL_DATA_ADDR;
	}
	*reg = inputs[addr];
	return 0;
}

static int holding_rd(uint16_t addr, uint16_t *reg)
{
	if (addr >= ARRAY_SIZE(holding)) {
		return MODBUS_EXC_ILLEGAL_DATA_ADDR;
	}
	*reg = holding[addr];
	return 0;
}

static int holding_wr(uint16_t addr, uint16_t reg)
{
	if (addr >= ARRAY_SIZE(holding)) {
		return MODBUS_EXC_ILLEGAL_DATA_ADDR;
	}
	holding[addr] = reg;
	return 0;
}

static int coil_rd(uint16_t addr, bool *state)
{
	if (addr != 0) {
		return MODBUS_EXC_ILLEGAL_DATA_ADDR;
	}
	*state = coil;
	return 0;
}

static int coil_wr(uint16_t addr, bool state)
{
	if (addr != 0) {
		return MODBUS_EXC_ILLEGAL_DATA_ADDR;
	}
	coil = state;
	return 0;
}

static struct modbus_user_callbacks cbs = {
	.input_reg_rd = input_rd,
	.holding_reg_rd = holding_rd,
	.holding_reg_wr = holding_wr,
	.coil_rd = coil_rd,
	.coil_wr = coil_wr,
};

/* The wire: what one UART sends, the other receives. */
static void wire(const struct device *dev, size_t size, void *peer)
{
	uint8_t buf[64];
	uint32_t n;

	while ((n = uart_emul_get_tx_data(dev, buf, sizeof(buf))) > 0) {
		uart_emul_put_rx_data(peer, buf, n);
	}
}

/* A line that cuts the unit's replies to their first bytes: a frame too short. */
static size_t cut_left;

static void wire_cut(const struct device *dev, size_t size, void *peer)
{
	uint8_t buf[64];
	uint32_t n;

	while ((n = uart_emul_get_tx_data(dev, buf, sizeof(buf))) > 0) {
		uint32_t keep = MIN(n, cut_left);

		if (keep > 0) {
			uart_emul_put_rx_data(peer, buf, keep);
			cut_left -= keep;
		}
	}
}

/* Modbus TCP: a loopback listener hands each request to a raw ADU server. */
static int tcp_conn = -1;
static int raw_server;

static int raw_server_tx(const int iface, const struct modbus_adu *adu, void *user)
{
	uint8_t hdr[8];

	modbus_raw_put_header(adu, hdr);
	zsock_send(tcp_conn, hdr, sizeof(hdr), 0);
	zsock_send(tcp_conn, adu->data, adu->length, 0);
	return 0;
}

static int recv_all(int s, uint8_t *buf, size_t len)
{
	while (len > 0) {
		ssize_t n = zsock_recv(s, buf, len, 0);

		if (n <= 0) {
			return -1;
		}
		buf += n;
		len -= n;
	}
	return 0;
}

static void tcp_server(void *a, void *b, void *c)
{
	int ls = POINTER_TO_INT(a);

	for (;;) {
		struct modbus_adu adu;
		uint8_t hdr[8];

		tcp_conn = zsock_accept(ls, NULL, NULL);
		while (tcp_conn >= 0 && recv_all(tcp_conn, hdr, sizeof(hdr)) == 0) {
			modbus_raw_get_header(&adu, hdr);
			if (recv_all(tcp_conn, adu.data, adu.length) < 0) {
				break;
			}
			modbus_raw_submit_rx(raw_server, &adu);
		}
		zsock_close(tcp_conn);
	}
}

K_THREAD_STACK_DEFINE(tcp_stack, 2048);
static struct k_thread tcp_thread;

static void servers_up(void)
{
	static bool up;
	struct modbus_iface_param rtu = {
		.mode = MODBUS_MODE_RTU,
		.server = { .user_cb = &cbs, .unit_id = UNIT },
		.serial = { .baud = 19200, .parity = UART_CFG_PARITY_NONE,
			    .stop_bits = UART_CFG_STOP_BITS_1 },
	};
	struct modbus_iface_param raw = {
		.mode = MODBUS_MODE_RAW,
		.server = { .user_cb = &cbs, .unit_id = UNIT },
		.rawcb = { .raw_tx_cb = raw_server_tx },
	};
	struct net_sockaddr_in addr = {
		.sin_family = NET_AF_INET,
		.sin_port = net_htons(TCP_PORT),
	};
	int ls, one = 1;

	struct modbus_iface_param app = rtu;

	if (up) {
		return;
	}
	up = true;
	/* The application's own client on the bridge's RTU interface, set up first. */
	app.server.user_cb = NULL;
	app.rx_timeout = 200000;
	zassert_ok(modbus_init_client(modbus_iface_get_by_name("modbus0"), app));
	uart_emul_callback_tx_data_ready_set(uart0, wire, (void *)uart1);
	uart_emul_callback_tx_data_ready_set(uart1, wire, (void *)uart0);
	zassert_ok(modbus_init_server(modbus_iface_get_by_name("modbus1"), rtu));

	raw_server = modbus_iface_get_by_name("RAW_1");
	zassert_ok(modbus_init_server(raw_server, raw));
	zsock_inet_pton(NET_AF_INET, "127.0.0.1", &addr.sin_addr);
	ls = zsock_socket(NET_AF_INET, NET_SOCK_STREAM, NET_IPPROTO_TCP);
	zassert_true(ls >= 0);
	zsock_setsockopt(ls, ZSOCK_SOL_SOCKET, ZSOCK_SO_REUSEADDR, &one, sizeof(one));
	zassert_ok(zsock_bind(ls, (struct net_sockaddr *)&addr, sizeof(addr)));
	zassert_ok(zsock_listen(ls, 1));
	k_thread_create(&tcp_thread, tcp_stack, K_THREAD_STACK_SIZEOF(tcp_stack), tcp_server,
			INT_TO_POINTER(ls), NULL, NULL, K_PRIO_PREEMPT(5), 0, K_NO_WAIT);
}

static const char config[] =
	"{\"buses\":["
	"{\"id\":\"rs485-0\",\"kind\":\"rtu\",\"serial\":\"modbus0\",\"baud\":19200,"
	" \"timeout_ms\":200,\"retries\":0,\"units\":[{\"id\":17,\"offline_after\":2,"
	" \"map\":{\"schema\":0,\"model\":\"test-meter\",\"poll_interval\":10,\"heartbeat\":86400,\"fields\":["
	"  {\"id\":\"temp\",\"function\":4,\"address\":0,\"type\":\"i16\",\"scale\":0.1,"
	"   \"unit\":\"Cel\"},"
	"  {\"id\":\"power\",\"function\":4,\"address\":2,\"type\":\"f32\",\"deadband\":5},"
	"  {\"id\":\"setpoint\",\"function\":3,\"address\":0,\"type\":\"u16\",\"writable\":true,"
	"   \"min\":0,\"max\":1000},"
	"  {\"id\":\"relay\",\"function\":1,\"address\":0,\"type\":\"bool\",\"writable\":true}"
	" ]}}]},"
	"{\"id\":\"lan-0\",\"kind\":\"tcp\",\"address\":\"127.0.0.1:5502\",\"timeout_ms\":500,"
	" \"retries\":0,\"units\":[{\"id\":17,\"map\":{\"model\":\"test-meter\",\"heartbeat\":86400,\"fields\":["
	"  {\"id\":\"temp\",\"function\":4,\"address\":0,\"type\":\"i16\",\"scale\":0.1}]}}]}"
	"]}";

static const char *const app_ifaces[] = { "modbus0", NULL };

static const char tcp_only[] =
	"{\"buses\":[{\"id\":\"lan-0\",\"kind\":\"tcp\",\"address\":\"127.0.0.1:5502\","
	"\"units\":[{\"id\":17,\"map\":{\"model\":\"test-meter\",\"fields\":["
	"{\"id\":\"temp\",\"function\":4,\"address\":0,\"type\":\"i16\"}]}}]}]}";

#define RTU_KEY "modbus:" EUI ".rs485-0.17"
#define TCP_KEY "modbus:" EUI ".lan-0.17"

static char tail[128];
static char msg[CONFIG_PKZ_MSG_BUF_SIZE];

static void drain(void)
{
	enum pkz_rec_kind kind;
	size_t len;

	for (int ret = 0; ret == 0 || ret == -EAGAIN;) {
		ret = pkz_store_peek(&kind, (uint8_t *)msg, sizeof(msg), &len);
		if (ret == 0) {
			pkz_store_ack();
		}
	}
}

/* Whether a value parses all the way down (pkz_val_doc looks at the first byte only). */
static bool parses(const struct pkz_val *v)
{
	struct pkz_iter it;
	struct pkz_val m;
	const char *k;
	size_t klen;
	int ret;

	if (v->type != PKZ_T_OBJECT && v->type != PKZ_T_ARRAY) {
		return true;
	}
	if (pkz_iter_init(&it, v) < 0) {
		return false;
	}
	while ((ret = pkz_iter_next(&it, &k, &klen, &m)) == 1) {
		if (!parses(&m)) {
			return false;
		}
	}
	return ret == 0;
}

/* The next adapter message: its topic after pulzr/a/dev-<EUI>/d/, and its JSON. */
static bool next(void)
{
	static uint8_t rec[CONFIG_PKZ_MSG_BUF_SIZE];
	enum pkz_rec_kind kind;
	struct pkz_val v;
	size_t len, n;

	if (pkz_store_peek(&kind, rec, sizeof(rec), &len) < 0) {
		return false;
	}
	pkz_store_ack();
	zassert_equal(kind, PKZ_REC_ADAPTER);
	n = strlen((char *)rec);
	strcpy(tail, (char *)rec);
	memcpy(msg, &rec[n + 1], len - n - 1);
	msg[len - n - 1] = '\0';
	/* Every message is a JSON object, whatever a command put in it. */
	zassert_true(pkz_val_doc(&v, PKZ_FMT_JSON, msg, strlen(msg)) == 0 && parses(&v), "%s: %s",
		     tail, msg);
	return true;
}

static void expect(const char *want_tail, const char *const *parts)
{
	zassert_true(next(), "no message, wanted %s", want_tail);
	zassert_str_equal(tail, want_tail);
	for (; *parts != NULL; parts++) {
		zassert_not_null(strstr(msg, *parts), "%s: no %s in %s", tail, *parts, msg);
	}
}

#define EXPECT(t, ...) expect((t), (const char *const[]){ __VA_ARGS__, NULL })

static void command(const char *key, const char *json)
{
	struct pkz_mb_cmd c = { .len = strlen(json) };

	strcpy(c.key, key);
	memcpy(c.body, json, c.len);
	pkz_mb_run_cmd(&c);
}

static int64_t clock_ms;

static void poll(void)
{
	/* Each pass as if a minute had gone by: past any poll interval and backoff. */
	clock_ms += 61000;
	(void)pkz_mb_poll(k_uptime_get() + clock_ms);
}

ZTEST(sdk, test_modbus_config_checks)
{
	char err[128];
	static const struct {
		const char *doc;
		const char *why;
	} bad[] = {
		{ "{\"buses\":[],\"x\":1}", "unknown member x" },
		{ "{\"buses\":[{\"id\":\"b\",\"serial\":\"nope\",\"units\":[]}]}", "serial" },
		{ "{\"buses\":[{\"id\":\"Bad\",\"serial\":\"modbus0\",\"units\":[]}]}", "bus id" },
		{ "{\"buses\":[{\"id\":\"b\",\"serial\":\"modbus0\",\"units\":[{\"id\":0}]}]}",
		  "unit id" },
		{ "{\"buses\":[{\"id\":\"b\",\"serial\":\"modbus0\",\"units\":[{\"id\":1,\"map\":"
		  "{\"model\":\"m\",\"fields\":[{\"id\":\"a\",\"function\":4,\"address\":0,"
		  "\"type\":\"u16\",\"writable\":true}]}}]}]}",
		  "only coils (1) and holding registers (3) are writable" },
		{ "{\"buses\":[{\"id\":\"b\",\"serial\":\"modbus0\",\"units\":[{\"id\":1,\"map\":"
		  "{\"model\":\"m\",\"fields\":[{\"id\":\"a\",\"function\":1,\"address\":0,"
		  "\"type\":\"u16\"}]}}]}]}",
		  "coils and discrete inputs are bool" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		err[0] = '\0';
		zassert_equal(pkz_mb_configure(PKZ_FMT_JSON, bad[i].doc, strlen(bad[i].doc), err,
					       sizeof(err)),
			      -EINVAL, "%s", bad[i].doc);
		zassert_not_null(strstr(err, bad[i].why), "%s: %s", bad[i].doc, err);
	}
}

ZTEST(sdk, test_modbus_bridge)
{
	struct pkz_creds saved = pkz_creds;
	struct timespec ts = { .tv_sec = 1793051880 };
	char err[128] = "";
	uint16_t reg;
	union {
		float f;
		uint32_t u;
	} power = { .f = 1234.5f };

	servers_up();
	zassert_ok(pkz_store_init());
	inputs[0] = 215; /* temp, 21.5 */
	inputs[2] = power.u >> 16;
	inputs[3] = power.u;
	holding[0] = 60;
	coil = false;

	/* As the application's pkz_config says it (the suite runs without pkz_init()). */
	((struct pkz_config *)pkz_cfg())->modbus_shared = app_ifaces;
	strcpy(pkz_creds.eui, EUI);
	pkz_creds.enrolled = true;
	sys_clock_settime(SYS_CLOCK_REALTIME, &ts);
	zassert_ok(pkz_mb_configure(PKZ_FMT_JSON, config, strlen(config), err, sizeof(err)),
		   "%s", err);
	drain();

	/* First pass: each unit says it is there, then everything it reads. */
	poll();
	EXPECT(RTU_KEY "/state", "{\"v\":1,\"online\":true,\"last_heard\":1793051880.",
	       "\"package\":\"test-meter\"}");
	EXPECT(RTU_KEY "/up", "{\"v\":1,\"seq\":", "\"temp\":21.5", "\"power\":1234.5",
	       "\"setpoint\":60", "\"relay\":false",
	       "\"r\":[{\"ts\":1793051880.", "}}],\"link\":{\"modbus\":{\"function\":1,"
	       "\"address\":0,\"count\":1,\"latency_ms\":");
	zassert_is_null(strstr(msg, "\"rx\""), "this device is no gateway: %s", msg);
	EXPECT(TCP_KEY "/state", "\"online\":true");
	EXPECT(TCP_KEY "/up", "\"temp\":21.5", "\"function\":4,\"address\":0,\"count\":1");
	zassert_false(next(), "%s %s", tail, msg);

	/* Nothing moved past its deadband: nothing to say. */
	power.f = 1238.0f;
	inputs[2] = power.u >> 16;
	inputs[3] = power.u;
	poll();
	zassert_false(next(), "%s %s", tail, msg);

	/* One field moved: it alone is reported. */
	inputs[0] = 230;
	poll();
	EXPECT(RTU_KEY "/up", "\"v\":{\"temp\":23}");
	zassert_is_null(strstr(msg, "power"), "%s", msg);
	EXPECT(TCP_KEY "/up", "\"v\":{\"temp\":23}");

	/* settings.set: written, echoed as settings by the command, answered ok. */
	command(RTU_KEY, "{\"v\":1,\"id\":\"c7e1a2b3-0001\",\"name\":\"settings.set\","
			 "\"params\":{\"setpoint\":75,\"relay\":true}}");
	zassert_equal(holding[0], 75);
	zassert_true(coil);
	EXPECT(RTU_KEY "/cmd/res", "{\"v\":1,\"id\":\"c7e1a2b3-0001\",\"status\":\"queued\"}");
	EXPECT(RTU_KEY "/cmd/res", "\"status\":\"sent\"");
	EXPECT(RTU_KEY "/cmd/res", "\"status\":\"delivered\"");
	EXPECT(RTU_KEY "/settings",
	       "{\"v\":1,\"values\":{\"setpoint\":75,\"relay\":true},\"by\":\"c7e1a2b3-0001\"}");
	EXPECT(RTU_KEY "/cmd/res", "\"status\":\"ok\",\"data\":{\"setpoint\":75,\"relay\":true}}");

	/* register.write by address; the value is read back on the next pass. */
	command(RTU_KEY, "{\"v\":1,\"id\":\"c7e1a2b3-0002\",\"name\":\"register.write\","
			 "\"params\":{\"address\":0,\"function\":3,\"value\":80}}");
	zassert_equal(holding[0], 80);
	drain();
	poll();
	EXPECT(RTU_KEY "/up", "\"setpoint\":80", "\"relay\":true");
	drain();

	/* A scan finds unit 17 alone, with what it holds. The configuration polls it
	 * already, so Pulzr hears nothing new; the application's client goes on too. */
	struct pkz_modbus_scan_req sreq = { .iface = "modbus0", .first = 15, .last = 18 };
	struct pkz_modbus_scan st;

	zassert_ok(pkz_modbus_scan(&sreq));
	zassert_equal(pkz_modbus_scan(&sreq), -EBUSY);
	while (pkz_mb_scan_step()) {
	}
	pkz_modbus_scan_status(&st);
	zassert_false(st.running);
	zassert_equal(st.n_hits, 1);
	zassert_equal(st.hits[0].unit, UNIT);
	zassert_equal(st.hits[0].err, 0);
	zassert_equal(st.hits[0].regs[0], 80);
	zassert_equal(st.timeouts, 3, "%u", st.timeouts);
	zassert_false(next(), "%s %s", tail, msg);
	sreq.address = 1; /* a register it lacks: there, and says so */
	sreq.first = sreq.last = UNIT;
	zassert_ok(pkz_modbus_scan(&sreq));
	while (pkz_mb_scan_step()) {
	}
	pkz_modbus_scan_status(&st);
	zassert_equal(st.hits[0].err, MODBUS_EXC_ILLEGAL_DATA_ADDR);
	sreq.address = 0;
	/* A reply cut short (-EMSGSIZE from Zephyr's client) is garbled, and the scan
	 * asks the rest: it used to stop there, as if the interface had failed. */
	sreq.first = 15;
	sreq.last = 18;
	cut_left = 3;
	uart_emul_callback_tx_data_ready_set(uart1, wire_cut, (void *)uart0);
	zassert_ok(pkz_modbus_scan(&sreq));
	while (pkz_mb_scan_step()) {
	}
	uart_emul_callback_tx_data_ready_set(uart1, wire, (void *)uart0);
	pkz_modbus_scan_status(&st);
	zassert_equal(st.n_hits, 1);
	zassert_equal(st.hits[0].unit, UNIT);
	zassert_equal(st.hits[0].err, -EIO, "%d", st.hits[0].err);
	zassert_equal(st.timeouts, 3, "%u", st.timeouts);
	zassert_equal(st.last, 18);
	sreq.first = 0;
	zassert_equal(pkz_modbus_scan(&sreq), -EINVAL);
	sreq.iface = "modbus9";
	sreq.first = 1;
	zassert_equal(pkz_modbus_scan(&sreq), -ENODEV);
	sreq.iface = "modbus0";

	/* Refusals, before the bus is touched. */
	command(RTU_KEY, "{\"v\":1,\"id\":\"c7e1a2b3-0003\",\"name\":\"settings.set\","
			 "\"params\":{\"temp\":1}}");
	EXPECT(RTU_KEY "/cmd/res", "\"status\":\"refused\",\"reason\":\"invalid\","
				   "\"detail\":\"temp is read only\"");
	command(RTU_KEY, "{\"v\":1,\"id\":\"c7e1a2b3-0004\",\"name\":\"settings.set\","
			 "\"params\":{\"setpoint\":5000}}");
	EXPECT(RTU_KEY "/cmd/res", "\"reason\":\"invalid\"", "outside the allowed range");
	command(RTU_KEY, "{\"v\":1,\"id\":\"c7e1a2b3-0008\",\"name\":\"settings.set\","
			 "\"params\":{\"no\\\"pe\":1}}");
	EXPECT(RTU_KEY "/cmd/res", "\"reason\":\"invalid\"", "no field no");
	command(RTU_KEY, "{\"v\":1,\"id\":\"c7e1a2b3-0005\",\"name\":\"reboot\"}");
	EXPECT(RTU_KEY "/cmd/res", "\"reason\":\"unknown\"");
	command("modbus:" EUI ".rs485-0.99", "{\"v\":1,\"id\":\"c7e1a2b3-0006\","
					     "\"name\":\"settings.set\",\"params\":{}}");
	EXPECT("modbus:" EUI ".rs485-0.99/cmd/res", "\"reason\":\"unknown\"");
	pkz_set_remote(false);
	command(RTU_KEY, "{\"v\":1,\"id\":\"c7e1a2b3-0007\",\"name\":\"settings.set\","
			 "\"params\":{\"setpoint\":1}}");
	pkz_set_remote(true);
	EXPECT(RTU_KEY "/cmd/res", "\"reason\":\"local_only\"");
	zassert_equal(holding[0], 80);

	/* The RTU unit stops answering: offline after offline_after polls. */
	zassert_ok(modbus_disable(modbus_iface_get_by_name("modbus1")));
	poll();
	zassert_false(next(), "%s %s", tail, msg);
	poll();
	EXPECT(RTU_KEY "/state", "{\"v\":1,\"online\":false,\"package\":\"test-meter\"}");

	/* A configuration without the RTU bus leaves the application's client as it was. */
	zassert_ok(pkz_mb_configure(PKZ_FMT_JSON, tcp_only, strlen(tcp_only), err, sizeof(err)),
		   "%s", err);
	poll();
	zassert_equal(modbus_read_input_regs(modbus_iface_get_by_name("modbus0"), UNIT, 0, &reg, 1),
		      -ETIMEDOUT, "the application's interface is still set up");

	/* With no bus on modbus0, a unit a scan finds is Pulzr's to add, under the
	 * interface's name. */
	struct modbus_iface_param srv = {
		.mode = MODBUS_MODE_RTU,
		.server = { .user_cb = &cbs, .unit_id = UNIT },
		.serial = { .baud = 19200, .parity = UART_CFG_PARITY_NONE,
			    .stop_bits = UART_CFG_STOP_BITS_1 },
	};

	zassert_ok(modbus_init_server(modbus_iface_get_by_name("modbus1"), srv));
	drain();
	zassert_ok(pkz_modbus_scan(&sreq));
	while (pkz_mb_scan_step()) {
	}
	EXPECT("modbus:" EUI ".modbus0.17/state", "{\"v\":1,\"online\":true,\"last_heard\":17930",
	       "\"diag\":{\"scan\":{\"function\":3,\"address\":0,\"regs\":[80,0]}}}");
	zassert_false(next(), "%s %s", tail, msg);

	/* A unit the application polls itself: said with host_polled when its
	 * answer changes and every 10 minutes, and no scan reports it. */
	const struct pkz_modbus_own probes[] = {
		{ .iface = "modbus0", .unit = UNIT, .name = "High \"air\"", .model = "SEN0438" },
	};
	const struct pkz_modbus_own bad[] = { { .iface = "modbus0", .unit = 0, .name = "x" } };

	zassert_equal(pkz_modbus_own(bad, 1), -EINVAL);
	zassert_ok(pkz_modbus_own(probes, ARRAY_SIZE(probes)));
	pkz_mb_own_step(k_uptime_get());
	EXPECT("modbus:" EUI ".modbus0.17/state",
	       "{\"v\":1,\"host_polled\":true,\"name\":\"High \\\"air\\\"\",\"model\":\"SEN0438\"}");
	pkz_modbus_heard("modbus0", UNIT, true);
	pkz_modbus_heard("modbus0", 99, true); /* not one of its own: nothing */
	pkz_mb_own_step(k_uptime_get());
	EXPECT("modbus:" EUI ".modbus0.17/state", "\"online\":true,\"last_heard\":17930");
	pkz_mb_own_step(k_uptime_get());
	pkz_modbus_heard("modbus0", UNIT, false);
	pkz_modbus_heard("modbus0", UNIT, false);
	pkz_mb_own_step(k_uptime_get());
	zassert_false(next(), "%s %s", tail, msg);
	pkz_modbus_heard("modbus0", UNIT, false);
	pkz_mb_own_step(k_uptime_get());
	EXPECT("modbus:" EUI ".modbus0.17/state", "\"online\":false,\"last_heard\":17930");
	pkz_mb_own_step(k_uptime_get() + 10 * 60 * 1000);
	EXPECT("modbus:" EUI ".modbus0.17/state", "\"online\":false");
	zassert_ok(pkz_modbus_scan(&sreq));
	while (pkz_mb_scan_step()) {
	}
	zassert_false(next(), "%s %s", tail, msg);
	zassert_ok(pkz_modbus_own(NULL, 0));
	zassert_ok(modbus_disable(modbus_iface_get_by_name("modbus1")));

	/* Leave the other suites a device as they found it. */
	(void)modbus_disable(modbus_iface_get_by_name("modbus0"));
	((struct pkz_config *)pkz_cfg())->modbus_shared = NULL;
	pkz_creds = saved;
	ts.tv_sec = 0;
	sys_clock_settime(SYS_CLOCK_REALTIME, &ts);
	(void)settings_delete("pkz/mb/doc");
	drain();
}

/* modbus.config as the network sends it: checked, answered, kept, and taken again at boot. */
ZTEST(sdk, test_modbus_config_command)
{
	static const char *const reqs[] = {
		"{\"name\":\"modbus.config\",\"params\":{\"buses\":[{\"id\":\"b\","
		"\"serial\":\"modbus0\",\"units\":[{\"id\":0}]}]}}",
		"{\"name\":\"modbus.config\",\"params\":{\"buses\":[{\"id\":\"lan-0\",\"kind\":\"tcp\","
		"\"address\":\"127.0.0.1:1502\",\"units\":[{\"id\":1,\"map\":{\"model\":\"m\","
		"\"fields\":[{\"id\":\"a\",\"function\":4,\"address\":0,\"type\":\"u16\"}]}}]}]}}",
	};
	static uint8_t answer[256];
	struct pkz_cmd cmd = { .id = "00112233445566778899aabbccddeeff" };
	struct pkz_val doc, ans;
	struct pkz_writer w;
	char s[128];

	for (int i = 0; i < ARRAY_SIZE(reqs); i++) {
		zassert_ok(pkz_val_doc(&doc, PKZ_FMT_JSON, reqs[i], strlen(reqs[i])));
		pkz_writer_init(&w, answer, sizeof(answer));
		pkz_cmd_run(&doc, true, &cmd, &w);
		zassert_ok(pkz_val_doc(&ans, PKZ_FMT_CBOR, answer, pkz_writer_len(&w)));
		zassert_true(pkz_get_str(&ans, "status", s, sizeof(s)) >= 0);
		zassert_str_equal(s, i == 0 ? "refused" : "ok");
		if (i == 0) {
			zassert_true(pkz_get_str(&ans, "detail", s, sizeof(s)) >= 0);
			zassert_not_null(strstr(s, "unit id must be 1-247"), "%s", s);
		}
	}
	/* What was kept is what a reboot loads. */
	zassert_ok(settings_load_subtree("pkz/mb"));
	(void)settings_delete("pkz/mb/doc");
}
