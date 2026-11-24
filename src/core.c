/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The SDK thread. It owns the session, the open up batch and the store's
 * publishing, and sleeps in one poll on the session's socket and an eventfd
 * that pkz_signal() writes, so other threads only set a flag and wake it.
 */

#include <errno.h>
#include <string.h>
#include <time.h>

#include <zephyr/logging/log.h>
#include <zephyr/net/conn_mgr_connectivity.h>
#include <zephyr/net/conn_mgr_monitor.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/net_mgmt.h>
#include <zephyr/net/sntp.h>
#include <zephyr/net/socket.h>
#include <zephyr/random/random.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/clock.h>
#include <zephyr/zvfs/eventfd.h>

#include "internal.h"

LOG_MODULE_REGISTER(pkz, CONFIG_PKZ_LOG_LEVEL);

/* 2026-01-01: a clock earlier than this has not been set. */
#define CLOCK_SANE_S 1767225600LL
#define STATE_EVERY_MS (15 * 60 * 1000)

uint8_t pkz_msg_buf[CONFIG_PKZ_MSG_BUF_SIZE];

static struct {
	struct pkz_config cfg;
	atomic_t flags;
	int efd;
	bool started;
	bool net_up;
	bool remote;
	uint32_t reconnects;
	int last_error;
	struct k_mutex mtx;
	struct pkz_rep rep;
	struct pkz_batch batch;
	int64_t entry_due;
	int64_t batch_opened;
	bool flush;
	int64_t state_due;
	int64_t sntp_due;
	int64_t next_try;
	uint32_t backoff_s;
	int64_t announce_due;
} pkz = {
	.efd = -1,
	.remote = true,
};

static struct pkz_field_state field_state[CONFIG_PKZ_FIELDS_MAX];
static K_SEM_DEFINE(shutdown_done, 0, 1);
static struct net_mgmt_event_callback l4_cb;

K_THREAD_STACK_DEFINE(pkz_stack, CONFIG_PKZ_THREAD_STACK_SIZE);
static struct k_thread pkz_thread_data;

void pkz_hex(const uint8_t *in, size_t len, char *out)
{
	static const char digits[] = "0123456789abcdef";

	for (size_t i = 0; i < len; i++) {
		out[2 * i] = digits[in[i] >> 4];
		out[2 * i + 1] = digits[in[i] & 0xf];
	}
	out[2 * len] = '\0';
}

void pkz_signal(enum pkz_flag flag)
{
	atomic_set_bit(&pkz.flags, flag);
	if (pkz.efd >= 0) {
		(void)zvfs_eventfd_write(pkz.efd, 1);
	}
}

const struct pkz_config *pkz_cfg(void)
{
	return &pkz.cfg;
}

void pkz_note_error(int err)
{
	if (err < 0) {
		pkz.last_error = err;
	}
}

int64_t pkz_now_ms(void)
{
	struct timespec ts;

	if (sys_clock_gettime(SYS_CLOCK_REALTIME, &ts) < 0) {
		return 0;
	}
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

bool pkz_time_ok(void)
{
	return pkz_now_ms() / 1000 >= CLOCK_SANE_S;
}

/* Settings at the top of the pkz tree; the rest have their own handlers. */
static int root_set(const char *name, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	if (settings_name_steq(name, "seq", NULL)) {
		uint32_t v;
		ssize_t n = read_cb(cb_arg, &v, sizeof(v));

		return n == sizeof(v) ? pkz_seq_load(v) : -EINVAL;
	}
	return -ENOENT;
}

SETTINGS_STATIC_HANDLER_DEFINE(pkz_root, "pkz", NULL, root_set, NULL, NULL);

static void l4_handler(struct net_mgmt_event_callback *cb, uint64_t event, struct net_if *iface)
{
	pkz.net_up = event == NET_EVENT_L4_CONNECTED;
	LOG_INF("network %s", pkz.net_up ? "up" : "down");
	pkz_signal(PKZ_F_NET_CHANGED);
}

const char *pkz_eui(void)
{
	return pkz_creds.eui;
}

void pkz_set_remote(bool remote)
{
	if (pkz.remote != remote) {
		pkz.remote = remote;
		pkz_signal(PKZ_F_STATE);
	}
}

bool pkz_remote(void)
{
	return pkz.remote;
}

void pkz_status_get(struct pkz_status *st)
{
	memset(st, 0, sizeof(*st));
	st->enrolled = pkz_creds.enrolled;
	st->net_up = pkz.net_up;
	st->connected = pkz_session_up();
	st->time_set = pkz_time_ok();
	st->remote = pkz.remote;
	strcpy(st->eui, pkz_creds.eui);
	st->seq = pkz_seq_peek();
	st->store_pending = pkz_store_pending();
	st->store_dropped = pkz_store_dropped();
	st->reconnects = pkz.reconnects;
	st->last_error = pkz.last_error;
}

int pkz_report(const char *field, double value)
{
	int idx = pkz_manifest_field(&pkz_manifest, field);

	if (idx < 0) {
		return -ENOENT;
	}
	k_mutex_lock(&pkz.mtx, K_FOREVER);
	if (pkz_rep_update(&pkz.rep, idx, value) && pkz.entry_due == INT64_MAX) {
		/* Gather what else changes in the next moment into the same entry. */
		pkz.entry_due = k_uptime_get() + CONFIG_PKZ_ENTRY_COALESCE_MS;
		k_mutex_unlock(&pkz.mtx);
		pkz_signal(PKZ_F_FLUSH);
		return 0;
	}
	k_mutex_unlock(&pkz.mtx);
	return 0;
}

void pkz_flush(void)
{
	k_mutex_lock(&pkz.mtx, K_FOREVER);
	pkz.entry_due = 0;
	pkz.flush = true;
	k_mutex_unlock(&pkz.mtx);
	pkz_signal(PKZ_F_FLUSH);
}

static int enc_batch(const void *ctx, uint32_t seq, uint8_t *buf, size_t size, size_t *len)
{
	return pkz_batch_encode(ctx, pkz_manifest.fields, seq, buf, size, len);
}

static void close_batch(void)
{
	if (pkz.batch.n_entries == 0) {
		return;
	}
	if (pkz_store_put(PKZ_REC_UP, enc_batch, &pkz.batch) < 0) {
		LOG_ERR("up batch of %u entries lost", pkz.batch.n_entries);
	}
	pkz_batch_reset(&pkz.batch);
	pkz.batch_opened = INT64_MAX;
}

/* Turn changes and due heartbeats into an entry, and close the batch when due. */
static void readings_tick(int64_t now)
{
	static struct pkz_rep_value vals[CONFIG_PKZ_FIELDS_MAX];
	int64_t wall;
	size_t n;

	/* Readings wait in their fields until they can be dated. */
	if (!pkz_time_ok()) {
		return;
	}
	wall = pkz_now_ms();

	k_mutex_lock(&pkz.mtx, K_FOREVER);
	/* Entries are timed in uptime, heartbeats in wall time like the readings' ts. */
	if (now >= pkz.entry_due || wall >= pkz_rep_next_due(&pkz.rep)) {
		if (pkz_batch_full(&pkz.batch, pkz.rep.n)) {
			close_batch();
		}
		n = pkz_rep_collect(&pkz.rep, wall, vals, ARRAY_SIZE(vals));
		if (n > 0) {
			if (pkz.batch.n_entries == 0) {
				pkz.batch_opened = now;
			}
			(void)pkz_batch_add(&pkz.batch, wall, vals, n);
		}
		pkz.entry_due = pkz_rep_pending(&pkz.rep) ? now + CONFIG_PKZ_ENTRY_COALESCE_MS
							   : INT64_MAX;
	}
	if (pkz.flush || now - pkz.batch_opened >= CONFIG_PKZ_BATCH_SECONDS * 1000LL) {
		close_batch();
		pkz.flush = false;
	}
	k_mutex_unlock(&pkz.mtx);
}

static int64_t readings_next(int64_t now)
{
	int64_t due;

	if (!pkz_time_ok()) {
		return now + 1000;
	}
	k_mutex_lock(&pkz.mtx, K_FOREVER);
	due = pkz.entry_due;
	if (pkz_rep_next_due(&pkz.rep) != INT64_MAX) {
		due = MIN(due, now + MAX(pkz_rep_next_due(&pkz.rep) - pkz_now_ms(), 0));
	}
	if (pkz.batch.n_entries > 0) {
		due = MIN(due, pkz.batch_opened + CONFIG_PKZ_BATCH_SECONDS * 1000LL);
	}
	k_mutex_unlock(&pkz.mtx);
	return due;
}

static void sntp_tick(int64_t now)
{
	struct sntp_time t;
	struct timespec ts;
	int ret;

	if (CONFIG_PKZ_SNTP_SERVER[0] == '\0' || !pkz.net_up || now < pkz.sntp_due) {
		return;
	}
	ret = sntp_simple(CONFIG_PKZ_SNTP_SERVER, 3000, &t);
	if (ret < 0) {
		LOG_WRN("SNTP: %d", ret);
		pkz.sntp_due = now + 30 * 1000;
		return;
	}
	ts.tv_sec = t.seconds;
	ts.tv_nsec = ((uint64_t)t.fraction * 1000000000ULL) >> 32;
	sys_clock_settime(SYS_CLOCK_REALTIME, &ts);
	pkz.sntp_due = now + CONFIG_PKZ_SNTP_RESYNC_MINUTES * 60 * 1000LL;
	LOG_INF("clock set: %lld", (long long)t.seconds);
	pkz_signal(PKZ_F_EVENTS);
}

static int publish_state(void)
{
	struct pkz_writer w;

	pkz_writer_init(&w, pkz_msg_buf, sizeof(pkz_msg_buf));
	pkz_state_encode(&w);
	if (!pkz_writer_ok(&w)) {
		return -ENOMEM;
	}
	return pkz_publish("state", pkz_msg_buf, pkz_writer_len(&w), true);
}

/* The last state (an install under way, say), then offline, then close. */
static void close_for_reboot(void)
{
	if (pkz_session_up()) {
		(void)publish_state();
		pkz_session_close();
	}
	pkz.next_try = INT64_MAX;
}

void pkz_shutdown(void)
{
	if (!pkz.started) {
		return;
	}
	if (k_current_get() == &pkz_thread_data) {
		close_for_reboot();
		return;
	}
	k_sem_reset(&shutdown_done);
	pkz_signal(PKZ_F_SHUTDOWN);
	(void)k_sem_take(&shutdown_done, K_SECONDS(5));
}

static void schedule_retry(int64_t now, int err)
{
	uint32_t jitter;

	pkz.backoff_s = pkz.backoff_s == 0
				? CONFIG_PKZ_BACKOFF_MIN_SECONDS
				: MIN(pkz.backoff_s * 2, CONFIG_PKZ_BACKOFF_MAX_SECONDS);
	/* Up to a quarter more, so a site's devices do not all return at once. */
	jitter = sys_rand32_get() % (pkz.backoff_s * 250 + 1);
	pkz.next_try = now + pkz.backoff_s * 1000LL + jitter;
	pkz_note_error(err);
	LOG_WRN("session: %d, retry in %u s", err, pkz.backoff_s);
}

static void pkz_main(void *a, void *b, void *c)
{
	ARG_UNUSED(a);
	ARG_UNUSED(b);
	ARG_UNUSED(c);

	for (;;) {
		int64_t now = k_uptime_get();
		atomic_val_t flags = atomic_clear(&pkz.flags);
		struct zsock_pollfd fds[2];
		int64_t wake;
		int nfds = 1;
		int ret;

		if (flags & (BIT(PKZ_F_NET_CHANGED) | BIT(PKZ_F_RECONNECT))) {
			if (pkz_session_up() && (!pkz.net_up || (flags & BIT(PKZ_F_RECONNECT)))) {
				pkz_session_close();
			}
			pkz.next_try = now;
			pkz.backoff_s = 0;
			pkz.announce_due = now;
		}
		if (flags & BIT(PKZ_F_ENROLLED)) {
			pkz.next_try = now;
		}
		if (flags & BIT(PKZ_F_SHUTDOWN)) {
			/* No reconnecting while the caller reboots. */
			close_for_reboot();
			k_sem_give(&shutdown_done);
		}

		sntp_tick(now);
		pkz_events_drain();
		readings_tick(now);

		if (IS_ENABLED(CONFIG_PKZ_ANNOUNCE) && !pkz_creds.enrolled && pkz.net_up &&
		    now >= pkz.announce_due) {
			uint32_t retry_s;

			/* adopted: enrolled now, and PKZ_F_ENROLLED connects it */
			(void)pkz_announce(&retry_s);
			pkz.announce_due = k_uptime_get() + retry_s * 1000LL;
		}

		if (!pkz_session_up() && pkz_creds.enrolled && pkz.net_up && now >= pkz.next_try) {
			ret = pkz_session_open();
			if (ret < 0) {
				schedule_retry(k_uptime_get(), ret);
			} else {
				pkz.backoff_s = 0;
				pkz.reconnects++;
				pkz.state_due = 0;
			}
		}

		if (pkz_session_up()) {
			if (flags & BIT(PKZ_F_STATE)) {
				pkz.state_due = 0;
			}
			if (now >= pkz.state_due && publish_state() >= 0) {
				pkz.state_due = now + STATE_EVERY_MS;
			}
			if (flags & BIT(PKZ_F_SETTINGS)) {
				struct pkz_writer w;

				pkz_writer_init(&w, pkz_msg_buf, sizeof(pkz_msg_buf));
				if (pkz_cfg_encode(&w) == 0) {
					(void)pkz_publish("settings", pkz_msg_buf, pkz_writer_len(&w),
							  true);
				}
			}
			pkz_session_service();
		}

		fds[0].fd = pkz.efd;
		fds[0].events = ZSOCK_POLLIN;
		wake = readings_next(now);
		if (pkz_session_up()) {
			fds[1].fd = pkz_session_fd();
			fds[1].events = ZSOCK_POLLIN;
			nfds = 2;
			wake = MIN(wake, now + pkz_session_keepalive_ms());
			wake = MIN(wake, pkz.state_due);
		} else if (pkz_creds.enrolled && pkz.net_up) {
			wake = MIN(wake, pkz.next_try);
		} else if (IS_ENABLED(CONFIG_PKZ_ANNOUNCE) && pkz.net_up) {
			wake = MIN(wake, pkz.announce_due);
		}
		if (CONFIG_PKZ_SNTP_SERVER[0] != '\0' && pkz.net_up) {
			wake = MIN(wake, pkz.sntp_due);
		}

		ret = zsock_poll(fds, nfds, (int)CLAMP(wake - k_uptime_get(), 0, 60000));
		if (ret > 0 && (fds[0].revents & ZSOCK_POLLIN)) {
			zvfs_eventfd_t v;

			(void)zvfs_eventfd_read(pkz.efd, &v);
		}
		if (nfds == 2 && ret > 0 && fds[1].revents != 0) {
			if (pkz_session_input() < 0) {
				pkz_session_close();
				schedule_retry(k_uptime_get(), -ECONNRESET);
				continue;
			}
		}
		if (pkz_session_up() && pkz_session_live() < 0) {
			pkz_session_close();
			schedule_retry(k_uptime_get(), -ETIMEDOUT);
		}
	}
}

int pkz_init(const struct pkz_config *cfg)
{
	int ret;

	if (pkz.started) {
		return -EALREADY;
	}
	if (pkz_manifest.n_fields > ARRAY_SIZE(field_state)) {
		LOG_ERR("manifest has %zu fields, CONFIG_PKZ_FIELDS_MAX is %d",
			pkz_manifest.n_fields, CONFIG_PKZ_FIELDS_MAX);
		return -ENOMEM;
	}
	pkz.cfg = *cfg;
	k_mutex_init(&pkz.mtx);
	pkz.rep.fields = pkz_manifest.fields;
	pkz.rep.st = field_state;
	pkz.rep.n = pkz_manifest.n_fields;
	pkz.entry_due = INT64_MAX;
	pkz.batch_opened = INT64_MAX;

	ret = pkz_store_init();
	if (ret < 0) {
		return ret;
	}
	pkz_ota_boot();

	pkz.efd = zvfs_eventfd(0, ZVFS_EFD_NONBLOCK);
	if (pkz.efd < 0) {
		LOG_ERR("eventfd: raise CONFIG_ZVFS_EVENTFD_MAX");
		return -ENFILE;
	}

	net_mgmt_init_event_callback(&l4_cb, l4_handler,
				     NET_EVENT_L4_CONNECTED | NET_EVENT_L4_DISCONNECTED);
	net_mgmt_add_event_callback(&l4_cb);

	k_thread_create(&pkz_thread_data, pkz_stack, K_THREAD_STACK_SIZEOF(pkz_stack), pkz_main,
			NULL, NULL, NULL, CONFIG_PKZ_THREAD_PRIORITY, 0, K_NO_WAIT);
	k_thread_name_set(&pkz_thread_data, "pkz");
	pkz.started = true;
#if defined(CONFIG_PKZ_MODBUS_BRIDGE)
	pkz_mb_start();
#endif

	/* Bring every interface up; conn_mgr reports L4 when one has an address. */
	(void)conn_mgr_all_if_up(true);
	(void)conn_mgr_all_if_connect(true);
	conn_mgr_mon_resend_status();

	LOG_INF("Parkeze Net SDK: %s, package %s",
		pkz_creds.enrolled ? pkz_creds.eui : "not enrolled", pkz_manifest.package);
	if (!pkz.net_up) {
		/* Nothing goes out until then, so say what the SDK is waiting for. */
		LOG_INF("waiting for the network: an interface with an address");
	}
	return 0;
}

static const char *iface_kind(struct net_if *iface)
{
	if (iface == NULL) {
		return NULL;
	}
#if defined(CONFIG_NET_L2_ETHERNET)
	if (net_if_l2(iface) == &NET_L2_GET_NAME(ETHERNET)) {
		return net_if_is_wifi(iface) ? "wifi" : "eth";
	}
#endif
#if defined(CONFIG_NET_L2_PPP)
	if (net_if_l2(iface) == &NET_L2_GET_NAME(PPP)) {
		return "cell";
	}
#endif
	return "other";
}

void pkz_state_encode(struct pkz_writer *w)
{
	struct net_if *iface = net_if_get_default();
	char ip[NET_IPV6_ADDR_LEN] = "";
	const char *kind = iface_kind(iface);

#if defined(CONFIG_NET_IPV4)
	struct net_in_addr *a = iface != NULL ? net_if_ipv4_get_global_addr(
							 iface, NET_ADDR_PREFERRED)
					      : NULL;

	if (a != NULL) {
		net_addr_ntop(NET_AF_INET, a, ip, sizeof(ip));
	}
#endif

	pkz_w_map_open(w, NULL);
	pkz_w_int(w, "proto", PKZ_PROTO);
	pkz_w_bool(w, "online", true);
	pkz_w_str(w, "fw", pkz.cfg.fw_version != NULL ? pkz.cfg.fw_version : "");
	pkz_w_str(w, "package", pkz_manifest.package);
	pkz_w_int(w, "uptime", k_uptime_get() / 1000);
	kind != NULL ? pkz_w_str(w, "iface", kind) : pkz_w_null(w, "iface");
	ip[0] != '\0' ? pkz_w_str(w, "ip", ip) : pkz_w_null(w, "ip");
	pkz_w_null(w, "rssi");
	pkz_w_null(w, "iccid");
	pkz_w_bool(w, "remote", pkz.remote);
	pkz_w_null(w, "tunnel");
	if (!pkz_ota_encode(w)) {
		pkz_w_null(w, "ota");
	}
	pkz_w_map_open(w, "store");
	pkz_w_int(w, "pending", pkz_store_pending());
	pkz_w_int(w, "dropped", pkz_store_dropped());
	pkz_w_map_close(w);
	pkz_w_map_close(w);
}
