/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Enrollment (protocol section 2): one HTTPS call with a code from the console.
 * Or, with no code, announcing: while not enrolled the device tells the
 * gateway it gets its address from (a PulzrOS router) that it is there, with
 * a CSR for a key it keeps until then; once an org admin adopts it, the next
 * announce is answered with what enrollment answers.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/data/json.h>
#include <zephyr/logging/log.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/net_ip.h>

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

struct announce_req {
	const char *mac;
	const char *csr;
	struct enroll_hw hw;
	const char *package;
	const char *eui;
};

static const struct json_obj_descr announce_descr[] = {
	JSON_OBJ_DESCR_PRIM(struct announce_req, mac, JSON_TOK_STRING),
	JSON_OBJ_DESCR_PRIM(struct announce_req, csr, JSON_TOK_STRING),
	JSON_OBJ_DESCR_OBJECT(struct announce_req, hw, hw_descr),
	JSON_OBJ_DESCR_PRIM(struct announce_req, package, JSON_TOK_STRING),
	JSON_OBJ_DESCR_PRIM(struct announce_req, eui, JSON_TOK_STRING),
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

/* Under enroll_mtx. */
static char csr[1024];
static char req_json[2048];
static char rsp_json[8192];
/* The answer, unescaped: PEM arrives with its newlines as \n. */
static char cert[2048];
static char ca[4096];
static char akey[256];

struct ident {
	bool have_mac;
	char mac[18];
	char eui[17];
};

static void ident(struct ident *id)
{
	uint8_t mac[6];

	id->have_mac = find_mac(mac);
	if (id->have_mac) {
		snprintf(id->mac, sizeof(id->mac), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1],
			 mac[2], mac[3], mac[4], mac[5]);
		eui_from_mac(mac, id->eui);
	} else {
		/* No MAC: the network gives a locally administered EUI. */
		id->mac[0] = '\0';
	}
}

static void hw_of(struct enroll_hw *hw, const struct ident *id)
{
	hw->model = CONFIG_BOARD;
	hw->fw = pkz_cfg()->fw_version != NULL ? pkz_cfg()->fw_version : "";
	hw->mac = id->mac;
}

/* POST req_json; the answer's body lands in rsp_json, parsed into @p doc. */
static int post(struct pkz_http *h, struct body *body, struct pkz_val *doc)
{
	int ret;

	body->buf = rsp_json;
	body->size = sizeof(rsp_json);
	body->len = 0;
	rsp_json[0] = '\0';
	h->method = "POST";
	h->content_type = PKZ_CT_JSON;
	h->body = (const uint8_t *)req_json;
	h->body_len = strlen(req_json);
	h->on_body = collect;
	h->user = body;
	ret = pkz_http_do(h);
	if (ret < 0) {
		return ret;
	}
	return pkz_val_doc(doc, PKZ_FMT_JSON, rsp_json, body->len) < 0 ? -EBADMSG : 0;
}

/* A 200: the identity the network issued, kept as the device's own. */
static int save(struct pkz_val *doc)
{
	char host[64];
	char eui[17];
	struct pkz_val broker;
	double port;
	int ret;

	akey[0] = '\0';
	(void)pkz_get_str(doc, "assertionKey", akey, sizeof(akey));
	if (pkz_get_str(doc, "eui", eui, sizeof(eui)) < 0 ||
	    pkz_get_str(doc, "certificate", cert, sizeof(cert)) < 0 ||
	    pkz_get_str(doc, "caChain", ca, sizeof(ca)) < 0 ||
	    pkz_obj_get(doc, "broker", &broker) < 0 ||
	    pkz_get_str(&broker, "host", host, sizeof(host)) < 0 ||
	    pkz_get_num(&broker, "port", &port) < 0 || port <= 0 || port > UINT16_MAX) {
		LOG_ERR("enrollment answer incomplete");
		return -EBADMSG;
	}

	ret = pkz_creds_save_enrollment(eui, cert, ca, host, (uint16_t)port, akey);
	if (ret == 0) {
		LOG_INF("enrolled as %s, broker %s:%u", eui, host, (uint16_t)port);
		pkz_signal(PKZ_F_ENROLLED);
	}
	return ret;
}

int pkz_enroll(const char *code)
{
	struct enroll_req req = {0};
	struct pkz_http h = {
		.host = CONFIG_PKZ_NET_HOST,
		.port = CONFIG_PKZ_NET_PORT,
		.tls = IS_ENABLED(CONFIG_PKZ_NET_TLS),
		.path = "/api/v1/devices/enroll",
		.timeout_ms = 30000,
	};
	struct body body;
	struct pkz_val doc;
	struct ident id;
	int ret;

	if (pkz_creds.enrolled) {
		return -EALREADY;
	}

	k_mutex_lock(&enroll_mtx, K_FOREVER);
	ret = pkz_csr(0, csr, sizeof(csr));
	if (ret < 0) {
		goto out;
	}

	ident(&id);
	req.code = code;
	req.csr = csr;
	req.eui = id.eui;
	hw_of(&req.hw, &id);
	ret = json_obj_encode_buf(req_descr, ARRAY_SIZE(req_descr) - (id.have_mac ? 0 : 1), &req,
				  req_json, sizeof(req_json));
	if (ret < 0) {
		goto out;
	}
	ret = post(&h, &body, &doc);
	if (ret == -EBADMSG) {
		LOG_ERR("enrollment answer: HTTP %d, not JSON", h.status);
	}
	if (ret < 0 && h.status == 0) {
		/* No answer at all (DNS, route, TLS, a timeout): not the code's
		 * fault, and not to be read as an expired one (410). The cause
		 * stays in pkz_status_get()'s last_error. */
		pkz_note_error(ret);
		ret = -ENOTCONN;
		k_mutex_unlock(&enroll_mtx);
		return ret;
	}
	if (ret < 0) {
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
	ret = save(&doc);
out:
	k_mutex_unlock(&enroll_mtx);
	pkz_note_error(ret);
	return ret;
}

#if defined(CONFIG_PKZ_ANNOUNCE)

#define HOUR_S 3600

int pkz_announce_at(const char *host, uint16_t port, uint32_t *retry_s)
{
	struct announce_req req = {0};
	struct pkz_http h = {
		.host = host,
		.port = port,
		.tls = true,
		.no_verify = true,
		.path = "/api/announce",
		.timeout_ms = 15000,
	};
	struct body body;
	struct pkz_val doc;
	struct ident id;
	double after = 0;
	int ret;

	*retry_s = HOUR_S;
	if (pkz_creds.enrolled) {
		return -EALREADY;
	}

	k_mutex_lock(&enroll_mtx, K_FOREVER);
	ret = pkz_csr_keep(0, csr, sizeof(csr));
	if (ret < 0) {
		goto out;
	}

	ident(&id);
	req.mac = id.mac;
	req.csr = csr;
	req.package = pkz_manifest.package;
	req.eui = id.eui;
	hw_of(&req.hw, &id);
	ret = json_obj_encode_buf(announce_descr,
				  ARRAY_SIZE(announce_descr) - (id.have_mac ? 0 : 1), &req, req_json,
				  sizeof(req_json));
	ret = ret ?: post(&h, &body, &doc);
	if (ret < 0) {
		/* No gateway answering here, or not a PulzrOS one. */
		LOG_DBG("announce to %s: %d", host, ret);
		goto out;
	}

	(void)pkz_get_num(&doc, "retryAfter", &after);
	switch (h.status) {
	case 200:
		ret = save(&doc);
		break;
	case 202: /* heard, not adopted yet */
	case 429:
		*retry_s = after >= 1 && after <= 24 * HOUR_S ? (uint32_t)after
							       : CONFIG_PKZ_ANNOUNCE_SECONDS;
		ret = h.status == 202 ? -EINPROGRESS : -EBUSY;
		break;
	default: /* 403: not this gateway's LAN client; 404, 405: no announce here */
		LOG_DBG("announce to %s: HTTP %d", host, h.status);
		ret = -EACCES;
		break;
	}
out:
	k_mutex_unlock(&enroll_mtx);
	return ret;
}

int pkz_announce(uint32_t *retry_s)
{
	struct net_if *iface = net_if_get_default();
	struct net_in_addr gw = iface != NULL ? net_if_ipv4_get_gw(iface)
					      : (struct net_in_addr){0};
	char host[NET_INET_ADDRSTRLEN];

	if (gw.s_addr == 0 || net_addr_ntop(NET_AF_INET, &gw, host, sizeof(host)) == NULL) {
		*retry_s = 60; /* no router yet: DHCP still going */
		return -ENETUNREACH;
	}
	return pkz_announce_at(host, CONFIG_PKZ_ANNOUNCE_PORT, retry_s);
}

#else

int pkz_announce(uint32_t *retry_s)
{
	*retry_s = 24 * 3600;
	return -ENOTSUP;
}

#endif /* CONFIG_PKZ_ANNOUNCE */

int pkz_unenroll(void)
{
	int ret = pkz_creds_forget();

	pkz_signal(PKZ_F_RECONNECT);
	return ret;
}
