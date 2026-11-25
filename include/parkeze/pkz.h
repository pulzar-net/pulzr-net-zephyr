/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Parkeze Net device SDK.
 *
 * Device protocol v0 over MQTT 5. The application calls pkz_init() once its
 * settings are loaded, reports readings with pkz_report(), raises events with
 * pkz_event(), and defines its commands with PKZ_COMMAND_DEFINE(). The SDK
 * keeps the session up across interfaces, stores what it cannot send, and
 * answers the built-in commands itself.
 */

#ifndef PARKEZE_PKZ_H_
#define PARKEZE_PKZ_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/iterable_sections.h>
#include <parkeze/pkz_manifest.h>
#include <parkeze/pkz_value.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Application hooks for a firmware update (protocol section 9). */
struct pkz_ota_hooks {
	/**
	 * The image is in the secondary slot and its size and SHA-256 match.
	 * Return 0 to stage it, or a negative errno to refuse it; @p why, if
	 * set, goes into state.ota.error. NULL stages every image.
	 */
	int (*preflight)(const char *version, const char **why);
	/**
	 * The image is staged. Reboot into it when it is safe, by calling
	 * pkz_ota_reboot(), now or later. NULL reboots at once.
	 */
	void (*install)(const char *version);
};

/** Called after the network changed a setting with settings.set. */
typedef void (*pkz_settings_cb_t)(const char *key);

struct pkz_config {
	/** Running firmware version, as state.fw and enrollment's hw.fw report it. */
	const char *fw_version;
	const struct pkz_ota_hooks *ota;
	pkz_settings_cb_t settings_changed;
	/**
	 * CONFIG_PKZ_MODBUS_BRIDGE: the bridge's configuration (JSON) until
	 * the network sends one with modbus.config. NULL for none.
	 */
	const char *modbus;
	/**
	 * CONFIG_PKZ_MODBUS_BRIDGE: the zephyr,modbus-serial interfaces (node
	 * names, NULL-terminated) the application set up as clients itself, for
	 * its own units. A bus on one shares it as it is, with the application's
	 * baud, framing and timeout: the bridge never sets it up or disables it,
	 * and Zephyr's client lock keeps the two from interleaving on the wire.
	 */
	const char *const *modbus_shared;
};

/**
 * Start the SDK. Settings must already be loaded (settings_load()), because
 * the SDK keeps its credentials, seq and settings there. If the device is
 * enrolled it connects whenever a network interface is up.
 */
int pkz_init(const struct pkz_config *cfg);

/**
 * Enroll with a code from the console: generate the device key, post the
 * CSR, and keep what comes back. Blocks until the network answers.
 *
 * @retval 0 enrolled
 * @retval -EALREADY already enrolled
 * @retval -EINVAL the network said the request was malformed (400)
 * @retval -ENOENT unknown or used code (404)
 * @retval -EEXIST the EUI belongs to another org (409)
 * @retval -ETIMEDOUT the code expired (410)
 * @retval -ENOTCONN the network did not answer (DNS, no route, TLS, a
 *         timeout); the cause is pkz_status_get()'s last_error
 */
int pkz_enroll(const char *code);

/** Forget the enrollment: credentials, keys and the stored broker. */
int pkz_unenroll(void);

/** The session as pkz status shows it. */
struct pkz_status {
	bool enrolled;
	bool net_up;
	bool connected;
	bool time_set;
	bool remote;
	char eui[17];
	uint32_t seq;
	uint32_t store_pending;
	uint32_t store_dropped;
	uint32_t reconnects;
	int last_error;
};

void pkz_status_get(struct pkz_status *st);

/** The device's EUI-64 as 16 lowercase hex digits, or "" before enrollment. */
const char *pkz_eui(void);

/**
 * Report a reading. Booleans and integers are numbers here; the manifest's
 * type decides how the value is sent. It goes out in the next up batch if it
 * moved past its deadband, or when its heartbeat is due.
 *
 * @retval -ENOENT device.json has no such field
 */
int pkz_report(const char *field, double value);

/** Close the open up batch now rather than when it is due. */
void pkz_flush(void);

/** One member of an event's data. */
struct pkz_kv {
	const char *key;
	enum pkz_type type;
	union {
		double num;
		int64_t i;
		bool b;
		const char *str;
	};
};

#define PKZ_KV_NUM(k, v)  { .key = (k), .type = PKZ_T_NUMBER, .num = (v) }
#define PKZ_KV_INT(k, v)  { .key = (k), .type = PKZ_T_INT, .i = (v) }
#define PKZ_KV_BOOL(k, v) { .key = (k), .type = PKZ_T_BOOL, .b = (v) }
#define PKZ_KV_STR(k, v)  { .key = (k), .type = PKZ_T_STRING, .str = (v) }

/**
 * Raise an event: a name from the package's event list, and how much it
 * matters (critical ones are what a phone is woken for). The name and data are
 * copied, so this is safe from any thread, including a zbus listener.
 *
 * @retval -EINVAL the name is empty or longer than CONFIG_PKZ_EVENT_NAME_MAX
 * @retval -ENOMEM the event queue or its string space is full
 */
int pkz_event(const char *name, enum pkz_sev sev, const struct pkz_kv *data, size_t n);

/** The device's local/remote switch: whether it takes remote commands now. */
void pkz_set_remote(bool remote);
bool pkz_remote(void);

/** Settings, in the settings subsystem under "pkz/cfg/k/<key>". */
int pkz_setting_num(const char *key, double *out);
int pkz_setting_bool(const char *key, bool *out);
int pkz_setting_str(const char *key, char *buf, size_t size);
/** A local change: checked against the schema, kept, and published with by "local". */
int pkz_setting_set_num(const char *key, double v);
int pkz_setting_set_bool(const char *key, bool v);
int pkz_setting_set_str(const char *key, const char *v);

/**
 * CONFIG_PKZ_MODBUS_BRIDGE: replace the bridge's configuration, as the
 * modbus.config command does: checked, kept, and in force from the next poll.
 *
 * @retval -EINVAL the document is not a valid configuration
 */
int pkz_modbus_config(const char *json, size_t len);

#if defined(CONFIG_PKZ_MODBUS_BRIDGE)
/** One address's answer to a scan's read. */
struct pkz_modbus_hit {
	uint8_t unit;
	/** 0: read, regs hold the registers; > 0: the unit's Modbus exception code (it is
	 *  there and said no); -EIO: a garbled reply (bad CRC, too short or long, a
	 *  wrong byte count, or another unit's frame) */
	int8_t err;
	uint16_t regs[2];
};

/** What a scan asks each address: two registers from @p address with @p function. */
struct pkz_modbus_scan_req {
	/** A zephyr,modbus-serial interface already set up: one the application runs
	 *  (named in modbus_shared) or one the bridge's configuration polls. */
	const char *iface;
	uint8_t first;    /**< 1-247 */
	uint8_t last;     /**< first-247 */
	uint8_t function; /**< 3 (holding) or 4 (input); 0 = 3 */
	uint16_t address;
	/** Progress, from the bridge thread: each answer (@p hit), and NULL for an
	 *  address that stayed silent. @p next is the address asked next, 0 when done. */
	void (*progress)(const struct pkz_modbus_hit *hit, uint8_t next, void *user);
	void *user;
};

/** A scan's state: running, or the last one's results. */
struct pkz_modbus_scan {
	bool running;
	char iface[24];
	uint8_t first, last;
	uint8_t next;      /**< the address being asked; 0 when not running */
	uint16_t timeouts; /**< addresses that never answered */
	uint8_t n_hits;
	uint8_t dropped;   /**< answers past CONFIG_PKZ_MODBUS_SCAN_HITS, counted only */
	struct pkz_modbus_hit hits[CONFIG_PKZ_MODBUS_SCAN_HITS];
};

/**
 * CONFIG_PKZ_MODBUS_BRIDGE: read two registers from one address now, from the
 * caller's thread. Zephyr's client lock keeps it apart from every other user of
 * the interface on the wire.
 *
 * @retval 0 read
 * @retval >0 the unit's Modbus exception code
 * @retval -ETIMEDOUT no answer
 * @retval -EIO a garbled reply
 * @retval -ENODEV no such interface, or nothing has set it up
 */
int pkz_modbus_probe(const char *iface, uint8_t unit, uint8_t function, uint16_t address,
		     uint16_t regs[2]);

/**
 * CONFIG_PKZ_MODBUS_BRIDGE: ask every address in a range, a few at a time in
 * the bridge's thread between its polls, so the application's own polling and
 * the bridge's go on. A unit that answers and that no bus of the configuration
 * polls is reported to Pulzr as `state` on modbus:<EUI>.<bus>.<unit>, which
 * Pulzr lists as found under the device for someone to add; <bus> is the
 * configured RTU bus on that interface, else the interface's name.
 *
 * @retval -EBUSY a scan is running
 * @retval -EINVAL a bad range or function
 * @retval -ENODEV no such interface
 */
int pkz_modbus_scan(const struct pkz_modbus_scan_req *req);

/** CONFIG_PKZ_MODBUS_BRIDGE: the running scan, or the last one's results. */
void pkz_modbus_scan_status(struct pkz_modbus_scan *out);

/** A unit the application polls itself, and reports the readings of as its own fields. */
struct pkz_modbus_own {
	/** The zephyr,modbus-serial interface it is on (node name, e.g. "modbus0"). */
	const char *iface;
	uint8_t unit; /**< its address, 1-247 */
	/** What the application calls it ("High air"); at most 32 characters kept. */
	const char *name;
	/** Its model, or NULL; at most 32 characters kept. */
	const char *model;
};

/**
 * CONFIG_PKZ_MODBUS_BRIDGE: the units the application polls itself, replacing
 * the last list (copied; call it again when one moves or is unfitted). Each is
 * reported to Pulzr as `state` on modbus:<EUI>.<bus>.<unit> with
 * "host_polled":true, its name and model, and whether it answers (from
 * pkz_modbus_heard()): when that changes, and every 10 minutes. Pulzr lists
 * them on the device's Bus Devices as its own, never to be added, and keeps no
 * readings for them. <bus> is as a scan's. A scan does not report them.
 *
 * @retval -EINVAL more than CONFIG_PKZ_MODBUS_OWN_MAX, or a bad address or interface name
 */
int pkz_modbus_own(const struct pkz_modbus_own *units, size_t n);

/**
 * CONFIG_PKZ_MODBUS_BRIDGE: how the application's last read of one of its own
 * units went. Offline after 3 unanswered in a row. Any thread; cheap.
 */
void pkz_modbus_heard(const char *iface, uint8_t unit, bool answered);
#endif /* CONFIG_PKZ_MODBUS_BRIDGE */

/**
 * Reboot into the staged image: from the install hook, or later from any
 * thread once it is safe. The device says offline first. Returns only if
 * nothing is staged.
 */
void pkz_ota_reboot(void);

/** The running image is good: keep it rather than let MCUboot roll back. */
int pkz_ota_confirm(void);

/** Why a command was refused or failed (protocol section 4). */
enum pkz_reason {
	PKZ_OK = 0,
	PKZ_LOCAL_ONLY,
	PKZ_REMOTE_FALSE,
	PKZ_UNKNOWN,
	PKZ_INVALID,
	PKZ_BUSY,
	PKZ_ERROR,
};

/** A command request being answered. */
struct pkz_cmd;

/** The command's name. */
const char *pkz_cmd_name(const struct pkz_cmd *cmd);
/** The sender's role and subject from the request's `by`. */
enum pkz_role pkz_cmd_role(const struct pkz_cmd *cmd);
const char *pkz_cmd_sub(const struct pkz_cmd *cmd);
/** The request id: the correlation data in hex. */
const char *pkz_cmd_id(const struct pkz_cmd *cmd);
/** Say why the command failed; goes into the answer's detail. */
void pkz_cmd_detail(struct pkz_cmd *cmd, const char *fmt, ...);

/**
 * A command handler. @p params has been checked against the command's
 * schema. Write the answer's data members into @p data (an open map).
 * Return PKZ_OK, or PKZ_BUSY, PKZ_ERROR or PKZ_INVALID with a detail.
 * Handlers run on the SDK thread and should return promptly.
 */
typedef enum pkz_reason (*pkz_command_handler_t)(struct pkz_cmd *cmd,
						  const struct pkz_val *params,
						  struct pkz_writer *data);

struct pkz_command {
	const char *name;
	const struct pkz_schema *params;
	pkz_command_handler_t handler;
};

/**
 * Define a command handler. @p _name is the command's name in commands.json,
 * which also says whether it is remote: false; @p _schema is the generated
 * check for its params (or NULL to take any object). The SDK refuses a
 * remote: false command, and every command while the remote switch is off,
 * before the handler runs. The network has already checked the params against
 * the whole schema and the sender's role; the device checks the part it models
 * again (types, enums, bounds, required, items), and the handler the rest.
 */
#define PKZ_COMMAND_DEFINE(_name, _schema, _handler)                                         \
	static const STRUCT_SECTION_ITERABLE(pkz_command, _CONCAT(pkz_command_, _handler)) = { \
		.name = (_name),                                                             \
		.params = (_schema),                                                         \
		.handler = (_handler),                                                       \
	}

#ifdef __cplusplus
}
#endif

#endif /* PARKEZE_PKZ_H_ */
