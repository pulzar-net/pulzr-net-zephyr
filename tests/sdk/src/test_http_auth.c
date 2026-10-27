/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The SDK's headers through Zephyr's HTTP server on loopback: the server
 * drops a captured header whole when it does not fit, so this checks that the
 * SDK's Kconfig defaults leave room for a full-size assertion and a Basic
 * header in one request.
 */

#include <stdio.h>
#include <string.h>

#include <zephyr/net/http/server.h>
#include <zephyr/net/http/service.h>
#include <zephyr/net/socket.h>
#include <zephyr/sys/base64.h>
#include <zephyr/ztest.h>
#include <parkeze/pkz_auth.h>

#include "fixtures.h"

#define PASSWORD "test-password"

static uint16_t port = 8091;

HTTP_SERVICE_DEFINE(auth_service, "127.0.0.1", &port, 1, 1, NULL, NULL, NULL);

/* What the handler saw, for the test thread to check. */
static struct {
	enum http_header_status status;
	char assertion[512];
	char authorization[128];
	int ret;
	enum pkz_role role;
	bool local;
} seen;

static K_SEM_DEFINE(handled, 0, 1);

static void copy_header(const struct http_request_ctx *req, const char *name, char *out,
			size_t size)
{
	out[0] = '\0';
	for (size_t i = 0; i < req->header_count; i++) {
		if (strcmp(req->headers[i].name, name) == 0) {
			strncpy(out, req->headers[i].value, size - 1);
		}
	}
}

static int handler(struct http_client_ctx *client, enum http_transaction_status status,
		   const struct http_request_ctx *req, struct http_response_ctx *rsp,
		   void *user_data)
{
	ARG_UNUSED(client);
	ARG_UNUSED(user_data);
	if (status != HTTP_SERVER_REQUEST_DATA_FINAL) {
		return 0;
	}
	seen.status = req->headers_status;
	copy_header(req, "X-Parkeze-Assertion", seen.assertion, sizeof(seen.assertion));
	copy_header(req, "Authorization", seen.authorization, sizeof(seen.authorization));
	seen.ret = pkz_http_authorize(req, &seen.role, &seen.local);
	rsp->status = HTTP_204_NO_CONTENT;
	rsp->final_chunk = true;
	k_sem_give(&handled);
	return 0;
}

static struct http_resource_detail_dynamic detail = {
	.common = {
		.type = HTTP_RESOURCE_TYPE_DYNAMIC,
		.bitmask_of_supported_http_methods = BIT(HTTP_GET),
	},
	.cb = handler,
};

HTTP_RESOURCE_DEFINE(auth_resource, auth_service, "/t", &detail);

static void request(const char *headers)
{
	struct net_sockaddr_in sa = { .sin_family = NET_AF_INET, .sin_port = net_htons(8091) };
	static char req[1024];
	char rsp[128];
	int fd, len;

	len = snprintf(req, sizeof(req), "GET /t HTTP/1.1\r\nHost: device\r\n%s\r\n", headers);
	zassert_true(len < sizeof(req));
	zassert_equal(zsock_inet_pton(NET_AF_INET, "127.0.0.1", &sa.sin_addr), 1);
	fd = zsock_socket(NET_AF_INET, NET_SOCK_STREAM, NET_IPPROTO_TCP);
	zassert_true(fd >= 0);
	zassert_ok(zsock_connect(fd, (struct net_sockaddr *)&sa, sizeof(sa)), "errno %d", errno);
	zassert_equal(zsock_send(fd, req, len, 0), len);
	zassert_ok(k_sem_take(&handled, K_SECONDS(5)), "the handler never ran");
	(void)zsock_recv(fd, rsp, sizeof(rsp), 0);
	zsock_close(fd);
}

ZTEST(sdk, test_http_auth_headers)
{
	static char headers[900];
	char basic[64];
	size_t n;
	psa_key_id_t key;
	struct pkz_assertion a;

	zassert_true(strlen(FIX_JWT_FULL) > 400, "the fixture is a full-size assertion");
	zassert_ok(pkz_local_password_set(PASSWORD));
	zassert_ok(base64_encode(basic, sizeof(basic), &n, "u:" PASSWORD, strlen("u:" PASSWORD)));
	zassert_ok(http_server_start());
	/* The server listens from its own thread; the test thread is cooperative. */
	k_msleep(100);

	/* Both headers in one request, as large as they come. */
	snprintf(headers, sizeof(headers),
		 "X-Parkeze-Assertion: " FIX_JWT_FULL "\r\nAuthorization: Basic %s\r\n", basic);
	request(headers);
	zassert_equal(seen.status, HTTP_HEADER_STATUS_OK, "a header was dropped");
	zassert_str_equal(seen.assertion, FIX_JWT_FULL);
	zassert_mem_equal(seen.authorization, "Basic ", 6);
	zassert_str_equal(seen.authorization + 6, basic);

	/* What arrived is the token, signature and all. */
	zassert_ok(psa_crypto_init());
	zassert_ok(pkz_assertion_key_import(fix_assertion_pub, strlen(fix_assertion_pub), &key));
	zassert_ok(pkz_assertion_verify_with(key, FIX_EUI, FIX_NOW, seen.assertion,
					     strlen(seen.assertion), &a));
	zassert_equal(strlen(a.sub), 63);
	zassert_equal(strlen(a.name), 63);
	zassert_ok(psa_destroy_key(key));

	/* Not enrolled here, so the assertion is refused, and not the password instead. */
	zassert_equal(seen.ret, -EACCES);

	snprintf(headers, sizeof(headers), "Authorization: Basic %s\r\n", basic);
	request(headers);
	zassert_ok(seen.ret);
	zassert_equal(seen.role, PKZ_ROLE_OWNER);
	zassert_true(seen.local);

	zassert_ok(http_server_stop());
}
