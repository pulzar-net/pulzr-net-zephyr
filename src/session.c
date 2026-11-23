/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The MQTT 5 session (protocol section 3): TLS with the device certificate,
 * the EUI as client id, the will, and the connect sequence. Only the SDK
 * thread calls in here. The client's callback records what arrived; the work
 * it implies (answering a command, publishing the next stored record) runs
 * after mqtt_input() returns, outside the client's lock.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/logging/log.h>
#include <zephyr/net/mqtt.h>
#include <zephyr/net/socket.h>

#include "internal.h"

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

/*
 * mbedTLS's own default heap is 512 bytes, and a module cannot change that
 * default (mbedTLS's Kconfig is read first), so a heap too small for the
 * session would only fail at run time. Measured in QEMU: a session holds
 * 9.4 KB between handshakes, the HTTPS roots parse to 7.2 KB, and a handshake
 * to an RSA-4096/2048 chain beside a session needs about 33 KB.
 */
#if defined(CONFIG_MBEDTLS_HEAP_SIZE) && CONFIG_MBEDTLS_HEAP_SIZE < 32768
#error "CONFIG_MBEDTLS_HEAP_SIZE: the session needs 32768, 65536 with HTTPS downloads beside it"
#endif

#define CONNACK_WAIT_MS 15000
#define CORR_MAX 64
/* pulzr/a/dev-<EUI>/d/modbus:<EUI>.<bus>.<unit>/cmd/res, the longest. */
#define TOPIC_MAX 128

static struct mqtt_client client;
static struct net_sockaddr_storage broker;
static uint8_t rx_buf[CONFIG_PKZ_MQTT_RX_BUF_SIZE];
static uint8_t tx_buf[CONFIG_PKZ_MQTT_TX_BUF_SIZE];
static char topic_prefix[40];
/* The Modbus bridge's adapter topics: pulzr/a/dev-<EUI>/d/ */
static char adapter_prefix[40];
static char will_topic_str[TOPIC_MAX];
static struct mqtt_topic will_topic;
static uint8_t will_payload[16];
static struct mqtt_utf8 will_message;
static sec_tag_t tls_tag;

static bool connected;
static int connack_result = -EINPROGRESS;
static uint16_t next_mid;
static uint16_t store_mid;

/* A command waiting to be run once mqtt_input() returns. */
static struct {
	bool pending;
	int64_t arrived_ms;
	bool has_expiry;
	uint32_t expiry_s;
	enum pkz_fmt fmt;
	uint8_t corr[CORR_MAX];
	size_t corr_len;
	char res_topic[TOPIC_MAX];
	uint8_t payload[CONFIG_PKZ_CMD_MAX_SIZE];
	size_t len;
} cmd_in;

static uint16_t mid(void)
{
	next_mid = next_mid == UINT16_MAX ? 1 : next_mid + 1;
	return next_mid;
}

static void topic(char *buf, size_t size, const char *leaf)
{
	snprintf(buf, size, "%s%s", topic_prefix, leaf);
}

static int publish_to(const char *t, const uint8_t *buf, size_t len, bool retain,
		      const uint8_t *corr, size_t corr_len, const char *ct)
{
	struct mqtt_publish_param p = {0};
	int ret;

	p.message.topic.topic.utf8 = (const uint8_t *)t;
	p.message.topic.topic.size = strlen(t);
	p.message.topic.qos = MQTT_QOS_1_AT_LEAST_ONCE;
	p.message.payload.data = (uint8_t *)buf;
	p.message.payload.len = len;
	p.message_id = mid();
	p.retain_flag = retain;
	p.prop.content_type.utf8 = (const uint8_t *)ct;
	p.prop.content_type.size = strlen(ct);
	if (corr != NULL) {
		p.prop.correlation_data.data = (uint8_t *)corr;
		p.prop.correlation_data.len = corr_len;
	}
	ret = mqtt_publish(&client, &p);
	return ret < 0 ? ret : p.message_id;
}

int pkz_publish(const char *leaf, const uint8_t *buf, size_t len, bool retain)
{
	char t[TOPIC_MAX];

	if (!connected) {
		return -ENOTCONN;
	}
	topic(t, sizeof(t), leaf);
	return publish_to(t, buf, len, retain, NULL, 0, PKZ_CT_CBOR);
}

#if defined(CONFIG_PKZ_MODBUS_BRIDGE)
/* pulzr/a/dev-<EUI>/d/<key>/cmd: a command to a Modbus unit, for the bridge. */
static bool take_adapter_command(const struct mqtt_publish_param *p)
{
	static struct pkz_mb_cmd c;
	const char *t = (const char *)p->message.topic.topic.utf8;
	size_t tlen = p->message.topic.topic.size;
	size_t plen = strlen(adapter_prefix);
	size_t klen = tlen - plen - strlen("/cmd");

	if (tlen <= plen + strlen("/cmd") || memcmp(t, adapter_prefix, plen) != 0 ||
	    memcmp(t + tlen - 4, "/cmd", 4) != 0 || klen >= sizeof(c.key) ||
	    p->message.payload.len > sizeof(c.body)) {
		return false;
	}
	memcpy(c.key, t + plen, klen);
	c.key[klen] = '\0';
	c.len = p->message.payload.len;
	if (mqtt_readall_publish_payload(&client, c.body, c.len) == 0) {
		(void)pkz_mb_cmd_in(&c);
	}
	return true;
}
#endif

static void take_command(const struct mqtt_publish_param *p)
{
	size_t len = p->message.payload.len;
	char want[TOPIC_MAX];
	int ret;

#if defined(CONFIG_PKZ_MODBUS_BRIDGE)
	if (take_adapter_command(p)) {
		return;
	}
#endif
	topic(want, sizeof(want), "cmd");
	if (p->message.topic.topic.size != strlen(want) ||
	    memcmp(p->message.topic.topic.utf8, want, strlen(want)) != 0 || cmd_in.pending ||
	    len > sizeof(cmd_in.payload) || !p->prop.rx.has_correlation_data ||
	    p->prop.correlation_data.len > sizeof(cmd_in.corr) ||
	    !p->prop.rx.has_response_topic || p->prop.response_topic.size >= TOPIC_MAX) {
		/* Not answerable: read it off the wire and let it go. */
		uint8_t sink[64];

		LOG_WRN("dropping a message on %.*s", p->message.topic.topic.size,
			p->message.topic.topic.utf8);
		while (len > 0) {
			size_t n = MIN(len, sizeof(sink));

			if (mqtt_readall_publish_payload(&client, sink, n) < 0) {
				return;
			}
			len -= n;
		}
		return;
	}

	ret = mqtt_readall_publish_payload(&client, cmd_in.payload, len);
	if (ret < 0) {
		return;
	}
	cmd_in.len = len;
	cmd_in.arrived_ms = k_uptime_get();
	cmd_in.has_expiry = p->prop.rx.has_message_expiry_interval;
	cmd_in.expiry_s = p->prop.message_expiry_interval;
	cmd_in.corr_len = p->prop.correlation_data.len;
	memcpy(cmd_in.corr, p->prop.correlation_data.data, cmd_in.corr_len);
	memcpy(cmd_in.res_topic, p->prop.response_topic.utf8, p->prop.response_topic.size);
	cmd_in.res_topic[p->prop.response_topic.size] = '\0';
	if (p->prop.rx.has_content_type) {
		cmd_in.fmt = p->prop.content_type.size == strlen(PKZ_CT_JSON) &&
					     memcmp(p->prop.content_type.utf8, PKZ_CT_JSON,
						    p->prop.content_type.size) == 0
				     ? PKZ_FMT_JSON
				     : PKZ_FMT_CBOR;
	} else {
		cmd_in.fmt = len > 0 && cmd_in.payload[0] == '{' ? PKZ_FMT_JSON : PKZ_FMT_CBOR;
	}
	cmd_in.pending = true;
}

static void on_event(struct mqtt_client *c, const struct mqtt_evt *evt)
{
	switch (evt->type) {
	case MQTT_EVT_CONNACK:
		connack_result = evt->result == 0 ? evt->param.connack.return_code : evt->result;
		if (connack_result == 0) {
			connected = true;
		}
		break;
	case MQTT_EVT_DISCONNECT:
		connected = false;
		LOG_INF("session closed: %d", evt->result);
		break;
	case MQTT_EVT_PUBLISH: {
		const struct mqtt_publish_param *p = &evt->param.publish;
		struct mqtt_puback_param ack = {.message_id = p->message_id};

		take_command(p);
		if (p->message.topic.qos == MQTT_QOS_1_AT_LEAST_ONCE) {
			(void)mqtt_publish_qos1_ack(c, &ack);
		}
		break;
	}
	case MQTT_EVT_PUBACK: {
		uint16_t id = evt->param.puback.message_id;

		if (evt->result != 0 || evt->param.puback.reason_code >= 0x80) {
			LOG_WRN("publish %u refused: 0x%02x", id, evt->param.puback.reason_code);
		}
		if (id == store_mid && store_mid != 0) {
			/* Refused or not, the network has had its say on this record. */
			pkz_store_ack();
			store_mid = 0;
			pkz_signal(PKZ_F_STORE);
		}
		break;
	}
	case MQTT_EVT_SUBACK:
		if (evt->result != 0) {
			LOG_ERR("subscribe refused: %d", evt->result);
		}
		break;
	default:
		break;
	}
}

static int resolve(void)
{
	struct zsock_addrinfo hints = {.ai_socktype = NET_SOCK_STREAM};
	struct zsock_addrinfo *res;
	const char *host = CONFIG_PKZ_BROKER_ADDR_OVERRIDE[0] != '\0'
				   ? CONFIG_PKZ_BROKER_ADDR_OVERRIDE
				   : pkz_creds.host;
	char port[6];
	int ret;

	snprintf(port, sizeof(port), "%u", pkz_creds.port);
	ret = zsock_getaddrinfo(host, port, &hints, &res);
	if (ret != 0) {
		LOG_ERR("resolve %s: %d", host, ret);
		return -EHOSTUNREACH;
	}
	memcpy(&broker, res->ai_addr, MIN(res->ai_addrlen, sizeof(broker)));
	zsock_freeaddrinfo(res);
	return 0;
}

static int wait_connack(void)
{
	int64_t until = k_uptime_get() + CONNACK_WAIT_MS;

	while (connack_result == -EINPROGRESS) {
		struct zsock_pollfd fd = {.fd = client.transport.tls.sock, .events = ZSOCK_POLLIN};
		int left = until - k_uptime_get();

		if (left <= 0) {
			return -ETIMEDOUT;
		}
		if (zsock_poll(&fd, 1, left) > 0) {
			int ret = mqtt_input(&client);

			if (ret < 0) {
				return ret;
			}
		}
	}
	return connack_result == 0 ? 0 : -ECONNREFUSED;
}

/* settings, state, then the store (protocol section 3). */
static int connect_sequence(void)
{
	struct mqtt_topic sub_topic[2];
	struct mqtt_subscription_list subs = {0};
	struct pkz_writer w;
	char cmd_topic[TOPIC_MAX];
	char adapter_cmd[TOPIC_MAX];
	int ret;

	topic(cmd_topic, sizeof(cmd_topic), "cmd");
	sub_topic[0].topic.utf8 = (const uint8_t *)cmd_topic;
	sub_topic[0].topic.size = strlen(cmd_topic);
	sub_topic[0].qos = MQTT_QOS_1_AT_LEAST_ONCE;
	subs.list = sub_topic;
	subs.list_count = 1;
	if (IS_ENABLED(CONFIG_PKZ_MODBUS_BRIDGE)) {
		/* Commands to the Modbus units, as a gateway's adapter takes them. */
		snprintf(adapter_cmd, sizeof(adapter_cmd), "%s+/cmd", adapter_prefix);
		sub_topic[1] = sub_topic[0];
		sub_topic[1].topic.utf8 = (const uint8_t *)adapter_cmd;
		sub_topic[1].topic.size = strlen(adapter_cmd);
		subs.list_count = 2;
	}
	subs.message_id = mid();
	ret = mqtt_subscribe(&client, &subs);
	if (ret < 0) {
		return ret;
	}

	pkz_writer_init(&w, pkz_msg_buf, sizeof(pkz_msg_buf));
	ret = pkz_cfg_encode(&w);
	ret = ret ?: pkz_publish("settings", pkz_msg_buf, pkz_writer_len(&w), true);
	if (ret < 0) {
		return ret;
	}

	pkz_writer_init(&w, pkz_msg_buf, sizeof(pkz_msg_buf));
	pkz_state_encode(&w);
	ret = pkz_publish("state", pkz_msg_buf, pkz_writer_len(&w), true);
	if (ret < 0) {
		return ret;
	}

	store_mid = 0;
	pkz_store_rewind();
	return 0;
}

int pkz_session_open(void)
{
	struct pkz_writer w;
	bool trial = pkz_creds.trial;
	int ret;

	snprintf(topic_prefix, sizeof(topic_prefix), "parkeze/device/%s/", pkz_creds.eui);
	snprintf(adapter_prefix, sizeof(adapter_prefix), "pulzr/a/dev-%s/d/", pkz_creds.eui);
	LOG_INF("connecting to %s:%u",
		CONFIG_PKZ_BROKER_ADDR_OVERRIDE[0] != '\0' ? CONFIG_PKZ_BROKER_ADDR_OVERRIDE
							    : pkz_creds.host,
		pkz_creds.port);
	ret = resolve();
	if (ret < 0) {
		return ret;
	}
	ret = pkz_creds_tls(&tls_tag);
	if (ret < 0) {
		LOG_ERR("TLS credentials: %d", ret);
		return ret;
	}

	mqtt_client_init(&client);
	client.broker = &broker;
	client.evt_cb = on_event;
	client.client_id.utf8 = (const uint8_t *)pkz_creds.eui;
	client.client_id.size = strlen(pkz_creds.eui);
	client.protocol_version = MQTT_VERSION_5_0;
	client.clean_session = 0;
	client.keepalive = CONFIG_PKZ_KEEPALIVE_SECONDS;
	client.rx_buf = rx_buf;
	client.rx_buf_size = sizeof(rx_buf);
	client.tx_buf = tx_buf;
	client.tx_buf_size = sizeof(tx_buf);

	client.transport.type = MQTT_TRANSPORT_SECURE;
	client.transport.tls.config.peer_verify = ZSOCK_TLS_PEER_VERIFY_REQUIRED;
	client.transport.tls.config.sec_tag_list = &tls_tag;
	client.transport.tls.config.sec_tag_count = 1;
	client.transport.tls.config.hostname = pkz_creds.host;

	/* The will: retained {"online": false}, in CBOR like everything else. */
	topic(will_topic_str, sizeof(will_topic_str), "state");
	will_topic.topic.utf8 = (const uint8_t *)will_topic_str;
	will_topic.topic.size = strlen(will_topic_str);
	will_topic.qos = MQTT_QOS_1_AT_LEAST_ONCE;
	pkz_writer_init(&w, will_payload, sizeof(will_payload));
	pkz_w_map_open(&w, NULL);
	pkz_w_bool(&w, "online", false);
	pkz_w_map_close(&w);
	will_message.utf8 = will_payload;
	will_message.size = pkz_writer_len(&w);
	client.will_topic = &will_topic;
	client.will_message = &will_message;
	client.will_retain = 1;
	client.will_prop.content_type.utf8 = (const uint8_t *)PKZ_CT_CBOR;
	client.will_prop.content_type.size = strlen(PKZ_CT_CBOR);

	connected = false;
	connack_result = -EINPROGRESS;
	cmd_in.pending = false;

	/* The TCP connection and the TLS handshake. */
	ret = mqtt_connect(&client);
	if (ret < 0) {
		LOG_ERR("connect: %d", ret);
	} else {
		ret = wait_connack();
		if (ret < 0) {
			if (ret == -ECONNREFUSED) {
				LOG_ERR("broker refused the session: reason %d", connack_result);
			} else {
				LOG_ERR("CONNACK: %d", ret);
			}
			mqtt_abort(&client);
		}
	}
	if (ret < 0) {
		connected = false;
		if (trial) {
			/* The renewed certificate did not work: back to the one that did. */
			LOG_WRN("renewed certificate refused (%d), keeping the old one", ret);
			pkz_creds_drop_trial();
		}
		return ret;
	}
	if (trial) {
		(void)pkz_creds_commit_trial();
	}

	LOG_INF("session up: %s", pkz_creds.eui);
	ret = connect_sequence();
	if (ret < 0) {
		pkz_session_close();
		return ret;
	}
	pkz_ota_on_connect();
	return 0;
}

void pkz_session_close(void)
{
	struct mqtt_disconnect_param d = {.reason_code = MQTT_DISCONNECT_NORMAL};

	if (connected) {
		/* A clean disconnect publishes no will, so say offline first. */
		(void)pkz_publish("state", will_payload, will_message.size, true);
		(void)mqtt_disconnect(&client, &d);
	} else {
		(void)mqtt_abort(&client);
	}
	connected = false;
	store_mid = 0;
	pkz_store_rewind();
}

bool pkz_session_up(void)
{
	return connected;
}

int pkz_session_fd(void)
{
	return client.transport.tls.sock;
}

int pkz_session_input(void)
{
	int ret = mqtt_input(&client);

	if (ret < 0) {
		return ret;
	}
	return connected ? 0 : -ENOTCONN;
}

int pkz_session_live(void)
{
	int ret;

	/* Two pings unanswered: the link is gone even if TCP has not noticed. */
	if (client.unacked_ping > 1) {
		return -ETIMEDOUT;
	}
	ret = mqtt_live(&client);
	return ret == -EAGAIN ? 0 : ret;
}

int pkz_session_keepalive_ms(void)
{
	return mqtt_keepalive_time_left(&client);
}

static void run_command(void)
{
	struct pkz_writer w;
	struct pkz_cmd cmd;
	struct pkz_val doc;
	char want[TOPIC_MAX];

	cmd_in.pending = false;
	if (pkz_cmd_expired(cmd_in.has_expiry, cmd_in.expiry_s, cmd_in.arrived_ms,
			    k_uptime_get())) {
		LOG_WRN("command expired before it could run");
		return;
	}
	/* The broker lets the device publish only to its own cmd/res. */
	topic(want, sizeof(want), "cmd/res");
	if (strcmp(cmd_in.res_topic, want) != 0) {
		LOG_WRN("command asks for an answer on %s", cmd_in.res_topic);
		return;
	}

	pkz_hex(cmd_in.corr, MIN(cmd_in.corr_len, 16), cmd.id);
	pkz_writer_init(&w, pkz_msg_buf, sizeof(pkz_msg_buf));
	if (pkz_val_doc(&doc, cmd_in.fmt, cmd_in.payload, cmd_in.len) < 0) {
		static const uint8_t empty_map[] = {0xa0};

		/* Answer "invalid" rather than leave the sender waiting. */
		pkz_val_doc(&doc, PKZ_FMT_CBOR, empty_map, sizeof(empty_map));
	}
	pkz_cmd_run(&doc, pkz_remote(), &cmd, &w);
	if (!pkz_writer_ok(&w)) {
		LOG_ERR("answer to %s too large", cmd.name);
		return;
	}
	(void)publish_to(cmd_in.res_topic, pkz_msg_buf, pkz_writer_len(&w), false, cmd_in.corr,
			 cmd_in.corr_len, PKZ_CT_CBOR);
}

void pkz_session_service(void)
{
	/* One more for the NUL that ends an adapter record's topic. */
	static uint8_t rec[CONFIG_PKZ_MSG_BUF_SIZE + 1];
	enum pkz_rec_kind kind;
	size_t len;
	int ret;

	if (cmd_in.pending) {
		run_command();
	}
	if (!connected || store_mid != 0) {
		return;
	}
	do {
		ret = pkz_store_peek(&kind, rec, sizeof(rec), &len);
	} while (ret == -EAGAIN);
	if (ret < 0) {
		return;
	}
	if (kind == PKZ_REC_ADAPTER) {
		/* The topic's tail, a NUL, then the JSON message (modbus.c). */
		size_t tail = strnlen((const char *)rec, len);
		char t[TOPIC_MAX];

		if (tail + 1 >= len || snprintf(t, sizeof(t), "%s%s", adapter_prefix, rec) >=
					       sizeof(t)) {
			pkz_store_ack();
			return;
		}
		ret = publish_to(t, &rec[tail + 1], len - tail - 1, false, NULL, 0, PKZ_CT_JSON);
	} else {
		ret = pkz_publish(kind == PKZ_REC_EVENT ? "event" : "up", rec, len, false);
	}
	if (ret > 0) {
		store_mid = ret;
	}
}
