/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Announcing to the gateway, against a stand-in on loopback whose certificate
 * no root the device carries vouches for: refused (403), heard (202), then
 * adopted (200, enrollment's answer). The key the CSR is for stays the same
 * until adopted, and adoption leaves the device enrolled.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/net/socket.h>
#include <zephyr/net/tls_credentials.h>
#include <zephyr/ztest.h>

#include "fixtures.h"
#include "internal.h"

#define PORT 8443
#define SERVER_TAG 4300

static K_THREAD_STACK_DEFINE(server_stack, 8192);
static struct k_thread server_thread;
static int listen_fd;
static char rsp[8192];
static char req[4096];
static size_t req_len;
static K_SEM_DEFINE(served, 0, 1);

/* JSON string body for a PEM: its newlines as \n. */
static size_t esc(char *out, const char *pem)
{
	size_t n = 0;

	for (; *pem != '\0'; pem++) {
		if (*pem == '\n') {
			out[n++] = '\\';
			out[n++] = 'n';
		} else {
			out[n++] = *pem;
		}
	}
	out[n] = '\0';
	return n;
}

/* One request in, rsp out. */
static void server(void *a, void *b, void *c)
{
	ARG_UNUSED(a);
	ARG_UNUSED(b);
	ARG_UNUSED(c);

	for (;;) {
		int fd = zsock_accept(listen_fd, NULL, NULL);
		char *hdr_end = NULL;
		long want = -1;

		if (fd < 0) {
			return;
		}
		req_len = 0;
		while (req_len < sizeof(req) - 1) {
			ssize_t n = zsock_recv(fd, &req[req_len], sizeof(req) - 1 - req_len, 0);

			if (n <= 0) {
				break;
			}
			req_len += n;
			req[req_len] = '\0';
			hdr_end = hdr_end ?: strstr(req, "\r\n\r\n");
			if (hdr_end != NULL && want < 0) {
				char *cl = strstr(req, "Content-Length: ");

				want = cl != NULL ? strtol(cl + 16, NULL, 10) : 0;
			}
			if (hdr_end != NULL && (long)(req + req_len - (hdr_end + 4)) >= want) {
				break;
			}
		}
		(void)zsock_send(fd, rsp, strlen(rsp), 0);
		zsock_close(fd);
		k_sem_give(&served);
	}
}

static void start_server(void)
{
	static const sec_tag_t tags[] = { SERVER_TAG };
	struct net_sockaddr_in sa = { .sin_family = NET_AF_INET, .sin_port = net_htons(PORT) };
	int verify = ZSOCK_TLS_PEER_VERIFY_NONE;

	(void)tls_credential_add(SERVER_TAG, TLS_CREDENTIAL_PUBLIC_CERTIFICATE, fix_broker_cert,
				 sizeof(fix_broker_cert));
	(void)tls_credential_add(SERVER_TAG, TLS_CREDENTIAL_PRIVATE_KEY, fix_broker_key,
				 sizeof(fix_broker_key));

	listen_fd = zsock_socket(NET_AF_INET, NET_SOCK_STREAM, NET_IPPROTO_TLS_1_2);
	zassert_true(listen_fd >= 0, "errno %d", errno);
	zassert_ok(zsock_setsockopt(listen_fd, ZSOCK_SOL_TLS, ZSOCK_TLS_SEC_TAG_LIST, tags,
				    sizeof(tags)));
	zassert_ok(zsock_setsockopt(listen_fd, ZSOCK_SOL_TLS, ZSOCK_TLS_PEER_VERIFY, &verify,
				    sizeof(verify)));
	zassert_equal(zsock_inet_pton(NET_AF_INET, "127.0.0.1", &sa.sin_addr), 1);
	zassert_ok(zsock_bind(listen_fd, (struct net_sockaddr *)&sa, sizeof(sa)), "errno %d",
		   errno);
	zassert_ok(zsock_listen(listen_fd, 1));
	k_thread_create(&server_thread, server_stack, K_THREAD_STACK_SIZEOF(server_stack), server,
			NULL, NULL, NULL, K_PRIO_PREEMPT(1), 0, K_NO_WAIT);
}

static void answer(const char *status, const char *json)
{
	snprintf(rsp, sizeof(rsp),
		 "HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
		 "Connection: close\r\n\r\n%s",
		 status, strlen(json), json);
}

static size_t pubkey(uint8_t *out, size_t size)
{
	size_t len = 0;

	zassert_equal(psa_export_public_key(pkz_key_id(0), out, size, &len), PSA_SUCCESS);
	return len;
}

ZTEST(sdk, test_announce)
{
	static char json[8192];
	uint8_t key1[65], key2[65];
	size_t len1, len2, n;
	uint32_t retry;

	zassert_ok(psa_crypto_init());
	(void)pkz_creds_forget();
	(void)psa_destroy_key(pkz_key_id(0));
	start_server();

	/* Refused: not that MAC on the gateway's LAN. An hour, no tight loop. */
	answer("403 Forbidden", "{\"error\":\"not on this LAN\"}");
	zassert_equal(pkz_announce_at("127.0.0.1", PORT, &retry), -EACCES);
	zassert_ok(k_sem_take(&served, K_SECONDS(10)));
	zassert_equal(retry, 3600);
	zassert_not_null(strstr(req, "POST /api/announce HTTP/1.1"));
	zassert_not_null(strstr(req, "\"csr\":\"-----BEGIN CERTIFICATE REQUEST-----"));
	zassert_not_null(strstr(req, "\"package\":\"sha256:"));
	zassert_not_null(strstr(req, "\"mac\":\""));
	zassert_not_null(strstr(req, "\"hw\":{\"model\":\""));
	len1 = pubkey(key1, sizeof(key1));

	/* Heard, not adopted: when the gateway says, and the same key. */
	answer("202 Accepted", "{\"retryAfter\":120}");
	zassert_equal(pkz_announce_at("127.0.0.1", PORT, &retry), -EINPROGRESS);
	zassert_ok(k_sem_take(&served, K_SECONDS(10)));
	zassert_equal(retry, 120);
	len2 = pubkey(key2, sizeof(key2));
	zassert_equal(len1, len2);
	zassert_mem_equal(key1, key2, len1, "a new key before adoption");

	/* Adopted: enrollment's answer, kept as the device's identity. */
	n = snprintf(json, sizeof(json), "{\"eui\":\"%s\",\"certificate\":\"", FIX_EUI);
	n += esc(&json[n], fix_device_cert);
	n += snprintf(&json[n], sizeof(json) - n, "\",\"caChain\":\"");
	n += esc(&json[n], fix_broker_ca);
	n += snprintf(&json[n], sizeof(json) - n,
		      "\",\"broker\":{\"host\":\"localhost\",\"port\":8883},\"assertionKey\":\"");
	n += esc(&json[n], fix_assertion_pub);
	snprintf(&json[n], sizeof(json) - n, "\",\"wireguard\":null}");
	answer("200 OK", json);
	zassert_ok(pkz_announce_at("127.0.0.1", PORT, &retry));
	zassert_ok(k_sem_take(&served, K_SECONDS(10)));
	zassert_true(pkz_creds.enrolled);
	zassert_ok(strcmp(pkz_creds.eui, FIX_EUI));
	zassert_equal(pkz_creds.port, 8883);
	len2 = pubkey(key2, sizeof(key2));
	zassert_mem_equal(key1, key2, len1, "adopted with another key");

	/* Enrolled: nothing more to announce. */
	zassert_equal(pkz_announce_at("127.0.0.1", PORT, &retry), -EALREADY);

	zsock_close(listen_fd);
	zassert_ok(pkz_creds_forget());
}

/* No answer from Pulzr Net is not an expired code: the UI tells them apart. */
ZTEST(sdk, test_enroll_no_answer)
{
	struct pkz_status st;

	zassert_ok(psa_crypto_init());
	(void)pkz_creds_forget();
	zassert_equal(pkz_enroll("PZ-TEST-CODE"), -ENOTCONN);
	pkz_status_get(&st);
	zassert_true(st.last_error < 0 && st.last_error != -ENOTCONN, "cause kept: %d",
		     st.last_error);
	(void)psa_destroy_key(pkz_key_id(0));
}
