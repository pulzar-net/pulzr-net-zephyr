/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/* One HTTP(S) request on its own connection, for enrollment and firmware. */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/logging/log.h>
#include <zephyr/net/http/client.h>
#include <zephyr/net/socket.h>
#include <zephyr/net/tls_credentials.h>

#include "internal.h"

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

static int connect_to(const char *host, uint16_t port, bool tls, bool no_verify)
{
	struct zsock_addrinfo hints = {
		.ai_family = NET_AF_UNSPEC,
		.ai_socktype = NET_SOCK_STREAM,
	};
	struct zsock_addrinfo *res, *ai;
	char portstr[6];
	int sock = -ENOENT;
	int ret;

	snprintf(portstr, sizeof(portstr), "%u", port);
	ret = zsock_getaddrinfo(host, portstr, &hints, &res);
	if (ret != 0) {
		LOG_ERR("resolve %s: %d", host, ret);
		return -EHOSTUNREACH;
	}

	for (ai = res; ai != NULL; ai = ai->ai_next) {
		sock = zsock_socket(ai->ai_family, NET_SOCK_STREAM,
				    tls ? NET_IPPROTO_TLS_1_2 : NET_IPPROTO_TCP);
		if (sock < 0) {
			sock = -errno;
			continue;
		}
		if (tls) {
			sec_tag_t tag;
			int none = ZSOCK_TLS_PEER_VERIFY_NONE;

			ret = pkz_creds_https_tag(&tag);
			ret = ret ?: zsock_setsockopt(sock, ZSOCK_SOL_TLS, ZSOCK_TLS_SEC_TAG_LIST, &tag,
						      sizeof(tag));
			ret = ret ?: (no_verify ? zsock_setsockopt(sock, ZSOCK_SOL_TLS,
								   ZSOCK_TLS_PEER_VERIFY, &none,
								   sizeof(none))
					      : zsock_setsockopt(sock, ZSOCK_SOL_TLS, ZSOCK_TLS_HOSTNAME,
								 host, strlen(host) + 1));
			if (ret < 0) {
				zsock_close(sock);
				sock = -EIO;
				continue;
			}
		}
		if (zsock_connect(sock, ai->ai_addr, ai->ai_addrlen) == 0) {
			break;
		}
		ret = -errno;
		zsock_close(sock);
		sock = ret;
	}
	zsock_freeaddrinfo(res);
	return sock;
}

static int on_response(struct http_response *rsp, enum http_final_call final, void *user)
{
	struct pkz_http *r = user;

	r->status = rsp->http_status_code;
	if (rsp->cr_present) {
		r->total = rsp->content_range.total;
	} else if (rsp->cl_present) {
		r->total = rsp->content_length;
	}
	if (rsp->body_found && rsp->body_frag_len > 0 && r->on_body != NULL) {
		return r->on_body(r->user, rsp->body_frag_start, rsp->body_frag_len);
	}
	return 0;
}

int pkz_http_do(struct pkz_http *r)
{
	static uint8_t recv_buf[1024];
	struct http_request req = {0};
	char portstr[6];
	int sock, ret;

	sock = connect_to(r->host, r->port, r->tls, r->no_verify);
	if (sock < 0) {
		return sock;
	}

	snprintf(portstr, sizeof(portstr), "%u", r->port);
	req.method = strcmp(r->method, "POST") == 0 ? HTTP_POST : HTTP_GET;
	req.url = r->path;
	req.host = r->host;
	req.port = portstr;
	req.protocol = "HTTP/1.1";
	req.header_fields = (const char **)r->headers;
	req.content_type_value = r->content_type;
	req.payload = (const char *)r->body;
	req.payload_len = r->body_len;
	req.response = on_response;
	req.recv_buf = recv_buf;
	req.recv_buf_len = sizeof(recv_buf);

	r->status = 0;
	r->total = 0;
	ret = http_client_req(sock, &req, r->timeout_ms, r);
	zsock_close(sock);
	if (ret < 0) {
		LOG_ERR("%s %s%s: %d", r->method, r->host, r->path, ret);
		return ret;
	}
	return r->status > 0 ? 0 : -EIO;
}
