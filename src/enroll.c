/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/* Enrollment (protocol section 2): one HTTPS call with a code from the console. */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/data/json.h>
#include <zephyr/logging/log.h>
#include <zephyr/net/net_if.h>

#include "internal.h"

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

struct enroll_hw {
	const char *model;
	const char *mac;
	const char *fw;
};

struct enroll_req {
	const char *code;
	const char *csr;
	const char *eui;
	struct enroll_hw hw;
};

static const struct json_obj_descr hw_descr[] = {
	JSON_OBJ_DESCR_PRIM(struct enroll_hw, model, JSON_TOK_STRING),
	JSON_OBJ_DESCR_PRIM(struct enroll_hw, mac, JSON_TOK_STRING),
	JSON_OBJ_DESCR_PRIM(struct enroll_hw, fw, JSON_TOK_STRING),
};

/* eui last, so a device without a MAC sends the same object minus it. */
static const struct json_obj_descr req_descr[] = {
	JSON_OBJ_DESCR_PRIM(struct enroll_req, code, JSON_TOK_STRING),
	JSON_OBJ_DESCR_PRIM(struct enroll_req, csr, JSON_TOK_STRING),
	JSON_OBJ_DESCR_OBJECT(struct enroll_req, hw, hw_descr),
	JSON_OBJ_DESCR_PRIM(struct enroll_req, eui, JSON_TOK_STRING),
};

static bool mac_of(struct net_if *iface, uint8_t mac[6])
{
	struct net_linkaddr *ll = iface != NULL ? net_if_get_link_addr(iface) : NULL;

	if (ll == NULL || ll->len != 6) {
		return false;
	}
	memcpy(mac, ll->addr, 6);
	return true;
}

/* The MAC the network matches against a gateway's LAN: the default
 * interface's, the one the application routes through, so a device with a
 * second port (a USB service link, say) is not known by that port's. Failing
 * that, the first interface with a MAC-48. */
static bool find_mac(uint8_t mac[6])
{
	if (mac_of(net_if_get_default(), mac)) {
		return true;
	}
	for (int i = 1; i <= 8; i++) {
		if (mac_of(net_if_get_by_index(i), mac)) {
			return true;
		}
	}
	return false;
}

/* IEEE: a8:61:0a:33:00:01 is a8610afffe330001. */
static void eui_from_mac(const uint8_t mac[6], char eui[17])
{
	uint8_t e[8] = {mac[0], mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]};

	pkz_hex(e, sizeof(e), eui);
}

struct body {
	char *buf;
	size_t size;
	size_t len;
};

static int collect(void *user, const uint8_t *data, size_t len)
{
	struct body *b = user;

	if (b->len + len >= b->size) {
		return -ENOSPC;
	}
	memcpy(&b->buf[b->len], data, len);
	b->len += len;
	b->buf[b->len] = '\0';
	return 0;
}

static K_MUTEX_DEFINE(enroll_mtx);

int pkz_enroll(const char *code)
{
	static char csr[1024];
	static char req_json[2048];
	static char rsp_json[8192];
	/* The answer, unescaped: PEM arrives with its newlines as \n. */
	static char cert[2048];
	static char ca[4096];
	static char akey[256];
	char host[64];
	struct pkz_val doc, broker;
	double port;
	struct enroll_req req = {0};
	struct body body = {.buf = rsp_json, .size = sizeof(rsp_json)};
	char mac_str[18];
	char eui[17];
	uint8_t mac[6];
	bool have_mac;
	int ret;

	if (pkz_creds.enrolled) {
		return -EALREADY;
	}

	k_mutex_lock(&enroll_mtx, K_FOREVER);
	ret = pkz_csr(0, csr, sizeof(csr));
	if (ret < 0) {
		goto out;
	}

	have_mac = find_mac(mac);
	req.code = code;
	req.csr = csr;
	req.hw.model = CONFIG_BOARD;
	req.hw.fw = pkz_cfg()->fw_version != NULL ? pkz_cfg()->fw_version : "";
	if (have_mac) {
		snprintf(mac_str, sizeof(mac_str), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1],
			 mac[2], mac[3], mac[4], mac[5]);
		eui_from_mac(mac, eui);
		req.hw.mac = mac_str;
		req.eui = eui;
	} else {
		/* No MAC: the network gives a locally administered EUI. */
		req.hw.mac = "";
	}

	ret = json_obj_encode_buf(req_descr, ARRAY_SIZE(req_descr) - (have_mac ? 0 : 1), &req,
				  req_json, sizeof(req_json));
	if (ret < 0) {
		goto out;
	}

	struct pkz_http h = {
		.method = "POST",
		.host = CONFIG_PKZ_NET_HOST,
		.port = CONFIG_PKZ_NET_PORT,
		.tls = IS_ENABLED(CONFIG_PKZ_NET_TLS),
		.path = "/api/v1/devices/enroll",
		.content_type = PKZ_CT_JSON,
		.body = (const uint8_t *)req_json,
		.body_len = strlen(req_json),
		.on_body = collect,
		.user = &body,
		.timeout_ms = 30000,
	};

	rsp_json[0] = '\0';
	ret = pkz_http_do(&h);
	if (ret < 0) {
		goto out;
	}

	if (pkz_val_doc(&doc, PKZ_FMT_JSON, rsp_json, body.len) < 0) {
		LOG_ERR("enrollment answer: HTTP %d, not JSON", h.status);
		ret = -EBADMSG;
		goto out;
	}
	switch (h.status) {
	case 200:
		break;
	case 400:
		ret = -EINVAL;
		break;
	case 404:
		ret = -ENOENT;
		break;
	case 409:
		ret = -EEXIST;
		break;
	case 410:
		ret = -ETIMEDOUT;
		break;
	default:
		ret = -EIO;
		break;
	}
	if (ret < 0) {
		char why[96] = "";

		(void)pkz_get_str(&doc, "error", why, sizeof(why));
		LOG_ERR("enrollment refused: %d %s", h.status, why);
		goto out;
	}
	akey[0] = '\0';
	(void)pkz_get_str(&doc, "assertionKey", akey, sizeof(akey));
	if (pkz_get_str(&doc, "eui", eui, sizeof(eui)) < 0 ||
	    pkz_get_str(&doc, "certificate", cert, sizeof(cert)) < 0 ||
	    pkz_get_str(&doc, "caChain", ca, sizeof(ca)) < 0 ||
	    pkz_obj_get(&doc, "broker", &broker) < 0 ||
	    pkz_get_str(&broker, "host", host, sizeof(host)) < 0 ||
	    pkz_get_num(&broker, "port", &port) < 0 || port <= 0 || port > UINT16_MAX) {
		LOG_ERR("enrollment answer incomplete");
		ret = -EBADMSG;
		goto out;
	}

	ret = pkz_creds_save_enrollment(eui, cert, ca, host, (uint16_t)port, akey);
	if (ret == 0) {
		LOG_INF("enrolled as %s, broker %s:%u", eui, host, (uint16_t)port);
		pkz_signal(PKZ_F_ENROLLED);
	}
out:
	k_mutex_unlock(&enroll_mtx);
	pkz_note_error(ret);
	return ret;
}

int pkz_unenroll(void)
{
	int ret = pkz_creds_forget();

	pkz_signal(PKZ_F_RECONNECT);
	return ret;
}
