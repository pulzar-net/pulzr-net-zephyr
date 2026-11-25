/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PARKEZE_PKZ_INTERNAL_H_
#define PARKEZE_PKZ_INTERNAL_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/net/tls_credentials.h>
#include <psa/crypto.h>
#include <parkeze/pkz.h>

#define PKZ_PROTO 0
#define PKZ_CT_CBOR "application/cbor"
#define PKZ_CT_JSON "application/json"

/* Readings (report.c): pure, driven with explicit times. */

struct pkz_field_state {
	double cur;
	double last_sent;
	int64_t sent_ms;
	bool has_cur;
	bool sent;
	bool dirty;
};

struct pkz_rep {
	const struct pkz_field *fields;
	struct pkz_field_state *st;
	size_t n;
};

struct pkz_rep_value {
	uint16_t field;
	double v;
};

struct pkz_batch_entry {
	int64_t ts_ms;
	uint16_t first;
	uint16_t n;
};

struct pkz_batch {
	struct pkz_batch_entry entries[CONFIG_PKZ_BATCH_MAX_ENTRIES];
	struct pkz_rep_value vals[CONFIG_PKZ_BATCH_MAX_VALUES];
	uint16_t n_entries;
	uint16_t n_vals;
};

/* Record a new value; true if it now needs sending. */
bool pkz_rep_update(struct pkz_rep *r, size_t idx, double v);
/* Take what changed past its deadband, and what is due a heartbeat. */
size_t pkz_rep_collect(struct pkz_rep *r, int64_t now_ms, struct pkz_rep_value *out, size_t max);
/* When the next heartbeat is due, INT64_MAX for never. */
int64_t pkz_rep_next_due(const struct pkz_rep *r);
bool pkz_rep_pending(const struct pkz_rep *r);

void pkz_batch_reset(struct pkz_batch *b);
int pkz_batch_add(struct pkz_batch *b, int64_t ts_ms, const struct pkz_rep_value *v, size_t n);
bool pkz_batch_full(const struct pkz_batch *b, size_t next_vals);
int pkz_batch_encode(const struct pkz_batch *b, const struct pkz_field *fields, uint32_t seq,
		     uint8_t *buf, size_t size, size_t *len);
bool pkz_w_ts(struct pkz_writer *w, const char *key, int64_t ts_ms);

/* Events (event.c). */

struct pkz_event_rec {
	char name[CONFIG_PKZ_EVENT_NAME_MAX + 1];
	enum pkz_sev sev;
	int64_t ts_ms;
	uint8_t n;
	struct pkz_kv data[CONFIG_PKZ_EVENT_DATA_MAX];
	char strs[CONFIG_PKZ_EVENT_STR_MAX];
};

int pkz_event_encode(const struct pkz_event_rec *ev, uint32_t seq, uint8_t *buf, size_t size,
		     size_t *len);
/* Move queued events into the store once the clock is set. */
void pkz_events_drain(void);

/* Store and forward (store.c). */

enum pkz_rec_kind {
	PKZ_REC_UP = 1,
	PKZ_REC_EVENT = 2,
	/* Adapter v1 (the Modbus bridge): the topic after pulzr/a/dev-<EUI>/d/, a NUL, JSON. */
	PKZ_REC_ADAPTER = 3,
};

int pkz_store_init(void);
/* Assign the next seq and append; the encoder writes the record with it. */
typedef int (*pkz_store_enc_t)(const void *ctx, uint32_t seq, uint8_t *buf, size_t size,
			       size_t *len);
int pkz_store_put(enum pkz_rec_kind kind, pkz_store_enc_t enc, const void *ctx);
/* The oldest record not yet acknowledged; -ENOENT when none. */
int pkz_store_peek(enum pkz_rec_kind *kind, uint8_t *buf, size_t size, size_t *len);
/* The record from pkz_store_peek() was acknowledged. */
void pkz_store_ack(void);
/* Replay from the oldest record again (after a reconnect). */
void pkz_store_rewind(void);
uint32_t pkz_store_pending(void);
uint32_t pkz_store_dropped(void);

/* seq: one counter for up and event, kept across reboots (seq.c). */
int pkz_seq_load(uint32_t next);
uint32_t pkz_seq_peek(void);
int pkz_seq_take(uint32_t *seq);

/* Commands (command.c). */

struct pkz_cmd {
	const char *name;
	char name_buf[48];
	char id[33];
	char sub[64];
	enum pkz_role role;
	char detail[128];
};

/* Whether a command may run; PKZ_OK or why not. */
enum pkz_reason pkz_cmd_gate(const struct pkz_command_def *def, const struct pkz_command *impl,
			     bool remote_on);
/* Whether a request's message expiry passed before it could run. */
bool pkz_cmd_expired(bool has_expiry, uint32_t remaining_s, int64_t arrived_ms, int64_t now_ms);
/* The rules for a command: the manifest's entry, else a built-in's default. */
const struct pkz_command_def *pkz_cmd_def(const char *name);
const struct pkz_command *pkz_cmd_impl(const char *name);
enum pkz_role pkz_role_parse(const struct pkz_val *v);
/* Run a decoded request and write the whole answer into @p w. */
void pkz_cmd_run(const struct pkz_val *req, bool remote_on, struct pkz_cmd *cmd,
		 struct pkz_writer *w);

/* Settings mirror (settings.c). */

int pkz_cfg_encode(struct pkz_writer *w);
/* The document's members, into an already open map. */
int pkz_cfg_members(struct pkz_writer *w);
/* Apply settings.set's values atomically; @p bad lists refused keys. */
int pkz_cfg_apply(const struct pkz_val *values, const char *by, char *bad, size_t bad_size);

/* The Modbus bridge (modbus.c). */

#if defined(CONFIG_PKZ_MODBUS_BRIDGE)
struct pkz_mb_cmd {
	char key[64];
	uint16_t len;
	uint8_t body[CONFIG_PKZ_MODBUS_CMD_MAX];
};

void pkz_mb_start(void);
/* A command from pulzr/a/dev-<EUI>/d/<key>/cmd, for the bridge thread. */
int pkz_mb_cmd_in(const struct pkz_mb_cmd *c);
/* Check, keep and take a configuration; -EINVAL with @p err if it is not one. */
int pkz_mb_configure(enum pkz_fmt fmt, const void *buf, size_t len, char *err, size_t err_size);
/* One pass over the units that are due; when the next is. The thread's loop, for tests. */
int64_t pkz_mb_poll(int64_t now);
/* A few addresses of a running scan; true while it has more. The thread's loop, for tests. */
bool pkz_mb_scan_step(void);
/* Report the application's own units that are due (pkz_modbus_own). */
void pkz_mb_own_step(int64_t now);
void pkz_mb_run_cmd(const struct pkz_mb_cmd *c);
struct shell;
void pkz_mb_shell(const struct shell *sh);
#endif

/* Credentials (creds.c). */

struct pkz_creds {
	bool enrolled;
	char eui[17];
	char host[64];
	uint16_t port;
	uint8_t key_slot;
	/* A renewed certificate waiting for its first session. */
	bool trial;
};

extern struct pkz_creds pkz_creds;

psa_key_id_t pkz_key_id(uint8_t slot);
/* Generate the key in @p slot (replacing any) and write a PEM CSR for it. */
int pkz_csr(uint8_t slot, char *pem, size_t size);
/* The same, but keep the key already in @p slot if there is one: an
 * announce shows the same key until it is adopted. */
int pkz_csr_keep(uint8_t slot, char *pem, size_t size);
int pkz_creds_save_enrollment(const char *eui, const char *cert, const char *ca, const char *host,
			      uint16_t port, const char *akey);
int pkz_creds_set_trial(const char *cert);
/* Make the trial certificate and its key the device's own. */
int pkz_creds_commit_trial(void);
void pkz_creds_drop_trial(void);
int pkz_creds_forget(void);
/* Register the session's credentials; returns the TLS tag to use. */
int pkz_creds_tls(sec_tag_t *tag);
int pkz_creds_https_tag(sec_tag_t *tag);
psa_key_id_t pkz_creds_assertion_key(void);

/* Announcing to the gateway while not enrolled (enroll.c). 0 once adopted
 * (enrolled), else negative; @p retry_s says when to announce again. */
int pkz_announce(uint32_t *retry_s);
int pkz_announce_at(const char *host, uint16_t port, uint32_t *retry_s);

/* HTTP(S) to the Parkeze Net host and firmware URLs (http.c). */

struct pkz_http {
	const char *method;
	const char *host;
	uint16_t port;
	bool tls;
	const char *path;
	const char *content_type;
	const uint8_t *body;
	size_t body_len;
	const char *const *headers;
	/* Called with each part of the body as it arrives. */
	int (*on_body)(void *user, const uint8_t *data, size_t len);
	void *user;
	int timeout_ms;
	/* TLS without checking the server's certificate: the gateway's announce,
	 * where only a CSR goes up and a certificate comes down. */
	bool no_verify;
	/* Out: the status code, and Content-Range's total if present. */
	int status;
	size_t total;
};

int pkz_http_do(struct pkz_http *r);

/* Firmware updates (ota.c). */

enum pkz_ota_phase {
	PKZ_OTA_NONE,
	PKZ_OTA_DOWNLOADING,
	PKZ_OTA_STAGED,
	PKZ_OTA_INSTALLING,
	PKZ_OTA_CONFIRMED,
	PKZ_OTA_ROLLED_BACK,
	PKZ_OTA_FAILED,
};

void pkz_ota_boot(void);
void pkz_ota_on_connect(void);
bool pkz_ota_encode(struct pkz_writer *w);

/* The core (core.c). */

enum pkz_flag {
	PKZ_F_NET_CHANGED,
	PKZ_F_FLUSH,
	PKZ_F_STATE,
	PKZ_F_SETTINGS,
	PKZ_F_STORE,
	PKZ_F_EVENTS,
	PKZ_F_RECONNECT,
	PKZ_F_ENROLLED,
	PKZ_F_SHUTDOWN,
};

void pkz_signal(enum pkz_flag flag);
const struct pkz_config *pkz_cfg(void);
int64_t pkz_now_ms(void);
bool pkz_time_ok(void);
void pkz_state_encode(struct pkz_writer *w);
void pkz_note_error(int err);
/* Say offline and close the session before a reboot; from any thread. */
void pkz_shutdown(void);

/* The MQTT session (session.c). */

int pkz_session_open(void);
void pkz_session_close(void);
bool pkz_session_up(void);
int pkz_session_fd(void);
int pkz_session_input(void);
int pkz_session_live(void);
int pkz_session_keepalive_ms(void);
int pkz_publish(const char *leaf, const uint8_t *buf, size_t len, bool retain);
void pkz_session_service(void);

/* Shared buffer for building outgoing messages, used on the SDK thread only. */
extern uint8_t pkz_msg_buf[CONFIG_PKZ_MSG_BUF_SIZE];

void pkz_hex(const uint8_t *in, size_t len, char *out);

#endif /* PARKEZE_PKZ_INTERNAL_H_ */
