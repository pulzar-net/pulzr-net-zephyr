/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The broker session's TLS, on loopback: the credentials as enrollment leaves
 * them (pkz_creds_tls), the device key a persistent PSA key, against a server
 * that wants a client certificate, in the profile of the local stack's PKI.
 */

#include <string.h>

#include <mbedtls/x509_crt.h>
#include <zephyr/net/socket.h>
#include <zephyr/net/tls_credentials.h>
#include <zephyr/ztest.h>

#include "fixtures.h"
#include "internal.h"

#define PORT 8883
#define SERVER_TAG 4200

static K_THREAD_STACK_DEFINE(server_stack, 8192);
static struct k_thread server_thread;
static int listen_fd;
static int server_ret;
static K_SEM_DEFINE(server_done, 0, 1);

static void server(void *a, void *b, void *c)
{
	char buf[4];
	int fd;

	ARG_UNUSED(a);
	ARG_UNUSED(b);
	ARG_UNUSED(c);
	/* The handshake runs inside accept(). */
	fd = zsock_accept(listen_fd, NULL, NULL);
	if (fd < 0) {
		server_ret = -errno;
	} else {
		server_ret = zsock_recv(fd, buf, sizeof(buf), 0) == sizeof(buf) &&
				     memcmp(buf, "ping", 4) == 0
			     ? 0
			     : -EBADMSG;
		(void)zsock_send(fd, "pong", 4, 0);
		zsock_close(fd);
	}
	k_sem_give(&server_done);
}

static void start_server(void)
{
	static const sec_tag_t tags[] = { SERVER_TAG };
	struct net_sockaddr_in sa = { .sin_family = NET_AF_INET, .sin_port = net_htons(PORT) };
	int verify = ZSOCK_TLS_PEER_VERIFY_REQUIRED;

	(void)tls_credential_add(SERVER_TAG, TLS_CREDENTIAL_CA_CERTIFICATE, fix_device_ca,
				 sizeof(fix_device_ca));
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
	zassert_ok(zsock_inet_pton(NET_AF_INET, "127.0.0.1", &sa.sin_addr) == 1 ? 0 : -1);
	zassert_ok(zsock_bind(listen_fd, (struct net_sockaddr *)&sa, sizeof(sa)), "errno %d",
		   errno);
	zassert_ok(zsock_listen(listen_fd, 1));
	k_thread_create(&server_thread, server_stack, K_THREAD_STACK_SIZEOF(server_stack), server,
			NULL, NULL, NULL, K_PRIO_PREEMPT(1), 0, K_NO_WAIT);
}

/* The device key in slot 0, made as pkz_csr() makes it but from a fixture. */
static void import_device_key(void)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t id = pkz_key_id(0);

	(void)psa_destroy_key(id);
	psa_set_key_id(&attr, id);
	psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_PERSISTENT);
	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attr, 256);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_SIGN_MESSAGE);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
	zassert_equal(psa_import_key(&attr, fix_device_key, sizeof(fix_device_key), &id),
		      PSA_SUCCESS);
}

ZTEST(sdk, test_tls_session)
{
	struct net_sockaddr_in sa = { .sin_family = NET_AF_INET, .sin_port = net_htons(PORT) };
	int verify = ZSOCK_TLS_PEER_VERIFY_REQUIRED;
	sec_tag_t tag;
	char buf[4];
	int fd;

	zassert_ok(psa_crypto_init());
	import_device_key();
	zassert_ok(pkz_creds_save_enrollment(FIX_EUI, fix_device_cert, fix_broker_ca, "localhost",
					     PORT, fix_assertion_pub));
	start_server();

	/* What the MQTT library does with the session's transport settings. */
	zassert_ok(pkz_creds_tls(&tag));
	fd = zsock_socket(NET_AF_INET, NET_SOCK_STREAM, NET_IPPROTO_TLS_1_2);
	zassert_true(fd >= 0);
	zassert_ok(zsock_setsockopt(fd, ZSOCK_SOL_TLS, ZSOCK_TLS_SEC_TAG_LIST, &tag, sizeof(tag)));
	zassert_ok(zsock_setsockopt(fd, ZSOCK_SOL_TLS, ZSOCK_TLS_PEER_VERIFY, &verify,
				    sizeof(verify)));
	zassert_ok(zsock_setsockopt(fd, ZSOCK_SOL_TLS, ZSOCK_TLS_HOSTNAME, "localhost",
				    sizeof("localhost")));
	zassert_equal(zsock_inet_pton(NET_AF_INET, "127.0.0.1", &sa.sin_addr), 1);
	zassert_ok(zsock_connect(fd, (struct net_sockaddr *)&sa, sizeof(sa)),
		   "handshake: errno %d", errno);
	zassert_equal(zsock_send(fd, "ping", 4, 0), 4);
	zassert_equal(zsock_recv(fd, buf, sizeof(buf), 0), 4);
	zassert_mem_equal(buf, "pong", 4);
	zsock_close(fd);

	zassert_ok(k_sem_take(&server_done, K_SECONDS(10)));
	zassert_ok(server_ret, "server: %d", server_ret);
	zsock_close(listen_fd);
	zassert_ok(pkz_creds_forget());
}

/* Every root the SDK ships for HTTPS parses: RSA ones need RSA key pairs. */
ZTEST(sdk, test_https_roots_parse)
{
	static char roots[8192];
	size_t len = sizeof(roots);
	mbedtls_x509_crt crt;
	sec_tag_t tag;
	int n = 0;

	zassert_ok(pkz_creds_https_tag(&tag));
	zassert_ok(tls_credential_get(tag, TLS_CREDENTIAL_CA_CERTIFICATE, roots, &len));
	mbedtls_x509_crt_init(&crt);
	zassert_ok(mbedtls_x509_crt_parse(&crt, (const unsigned char *)roots, len),
		   "a root did not parse");
	for (const mbedtls_x509_crt *c = &crt; c != NULL && c->raw.len > 0; c = c->next) {
		n++;
	}
	mbedtls_x509_crt_free(&crt);
	zassert_equal(n, 4);
}
