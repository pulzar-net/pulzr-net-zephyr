/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * A chamber heater under band control, simulated so the sample runs
 * anywhere. It takes mode.set from the network, refuses safety.reset
 * remotely (only the device's own UI may acknowledge an E-stop), mirrors its
 * settings, forwards alarms from zbus as events, takes firmware updates when
 * the heater is off, and serves a small web UI that X-Parkeze-Assertion or
 * the local password opens.
 */

#include <stdio.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/net/http/server.h>
#include <zephyr/net/http/service.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/reboot.h>
#include <zephyr/zbus/zbus.h>
#include <parkeze/pkz.h>
#include <parkeze/pkz_auth.h>
#include <parkeze/pkz_zbus.h>

#include "pkz_manifest_gen.h"

LOG_MODULE_REGISTER(controller, LOG_LEVEL_INF);

enum mode { MODE_OFF, MODE_AUTO, MODE_HOLD };
static const char *const mode_names[] = { "off", "auto", "hold" };

static struct {
	enum mode mode;
	double t;
	bool heater;
	bool estop;
	bool reboot_when_off;
} plant = { .mode = MODE_AUTO, .t = 30.0 };

static K_MUTEX_DEFINE(plant_mtx);

/* Alarms, as the application's own code would publish them. */
struct alarm {
	const char *name;
	uint8_t bit;
};

static bool alarm_event(const struct zbus_channel *chan, const void *msg,
			struct pkz_zbus_event *ev)
{
	const struct alarm *a = msg;

	ARG_UNUSED(chan);
	ev->name = "alarm.raised";
	ev->sev = PKZ_SEV_CRITICAL;
	ev->data[0] = (struct pkz_kv)PKZ_KV_STR("alarm", a->name);
	ev->data[1] = (struct pkz_kv)PKZ_KV_INT("bit", a->bit);
	ev->n = 2;
	return true;
}

PKZ_ZBUS_EVENT_LISTENER(alarm_to_pkz, alarm_event);

ZBUS_CHAN_DEFINE(alarm_chan, struct alarm, NULL, NULL, ZBUS_OBSERVERS(alarm_to_pkz),
		 ZBUS_MSG_INIT(0));

static enum pkz_reason mode_set(struct pkz_cmd *cmd, const struct pkz_val *params,
				struct pkz_writer *data)
{
	char mode[8];

	(void)pkz_get_str(params, "mode", mode, sizeof(mode));
	k_mutex_lock(&plant_mtx, K_FOREVER);
	if (plant.estop) {
		k_mutex_unlock(&plant_mtx);
		pkz_cmd_detail(cmd, "E-stop is latched");
		return PKZ_BUSY;
	}
	for (size_t i = 0; i < ARRAY_SIZE(mode_names); i++) {
		if (strcmp(mode, mode_names[i]) == 0) {
			plant.mode = i;
		}
	}
	k_mutex_unlock(&plant_mtx);
	pkz_report("sys.mode", plant.mode);
	pkz_w_str(data, "mode", mode_names[plant.mode]);
	return PKZ_OK;
}

PKZ_COMMAND_DEFINE("mode.set", &pkz_schema_cmd_mode_set, mode_set);

/* remote: false: the SDK refuses it from the network; the web UI below may do it. */
static enum pkz_reason safety_reset(struct pkz_cmd *cmd, const struct pkz_val *params,
				   struct pkz_writer *data)
{
	ARG_UNUSED(cmd);
	ARG_UNUSED(params);
	ARG_UNUSED(data);
	plant.estop = false;
	return PKZ_OK;
}

PKZ_COMMAND_DEFINE("safety.reset", &pkz_schema_cmd_safety_reset, safety_reset);

static void settings_changed(const char *key)
{
	LOG_INF("setting %s changed by the network", key);
}

/* Updates wait until the heater is off. */
static int ota_preflight(const char *version, const char **why)
{
	if (plant.estop) {
		*why = "E-stop is latched";
		return -EBUSY;
	}
	LOG_INF("firmware %s staged", version);
	return 0;
}

static void ota_install(const char *version)
{
	k_mutex_lock(&plant_mtx, K_FOREVER);
	if (plant.heater) {
		LOG_INF("installing %s when the heater is off", version);
		plant.reboot_when_off = true;
		k_mutex_unlock(&plant_mtx);
		return;
	}
	k_mutex_unlock(&plant_mtx);
	pkz_ota_reboot();
}

static const struct pkz_ota_hooks ota_hooks = {
	.preflight = ota_preflight,
	.install = ota_install,
};

static const struct pkz_config cfg = {
	.fw_version = "1.0.0",
	.ota = &ota_hooks,
	.settings_changed = settings_changed,
};

/*
 * The web UI: GET /api/status for any role; POST /api/estop-reset for an owner
 * at the device itself (the local password), as safety.reset is remote: false.
 */
static uint16_t ui_port = 8080;

HTTP_SERVICE_DEFINE(ui_service, NULL, &ui_port, CONFIG_HTTP_SERVER_MAX_CLIENTS, 4, NULL, NULL,
		    NULL);

static const struct http_header www_auth[] = {
	{ .name = "WWW-Authenticate", .value = "Basic realm=\"device\"" },
};

static bool authorize(const struct http_request_ctx *req, struct http_response_ctx *rsp,
		      enum pkz_role need, bool need_local)
{
	enum pkz_role role;
	bool local;

	if (pkz_http_authorize(req, &role, &local) < 0) {
		rsp->status = HTTP_401_UNAUTHORIZED;
		rsp->headers = www_auth;
		rsp->header_count = ARRAY_SIZE(www_auth);
		rsp->final_chunk = true;
		return false;
	}
	if (role < need || (need_local && !local)) {
		rsp->status = HTTP_403_FORBIDDEN;
		rsp->final_chunk = true;
		return false;
	}
	return true;
}

static int status_handler(struct http_client_ctx *client, enum http_transaction_status status,
			  const struct http_request_ctx *req, struct http_response_ctx *rsp,
			  void *user_data)
{
	static char body[160];

	ARG_UNUSED(client);
	ARG_UNUSED(user_data);
	if (status != HTTP_SERVER_REQUEST_DATA_FINAL ||
	    !authorize(req, rsp, PKZ_ROLE_VIEWER, false)) {
		return 0;
	}
	snprintf(body, sizeof(body),
		 "{\"mode\":\"%s\",\"t\":%.1f,\"heater\":%s,\"estop\":%s,\"eui\":\"%s\"}",
		 mode_names[plant.mode], plant.t, plant.heater ? "true" : "false",
		 plant.estop ? "true" : "false", pkz_eui());
	rsp->body = body;
	rsp->body_len = strlen(body);
	rsp->final_chunk = true;
	return 0;
}

static struct http_resource_detail_dynamic status_detail = {
	.common = {
		.type = HTTP_RESOURCE_TYPE_DYNAMIC,
		.bitmask_of_supported_http_methods = BIT(HTTP_GET),
	},
	.cb = status_handler,
};

HTTP_RESOURCE_DEFINE(status_resource, ui_service, "/api/status", &status_detail);

static int estop_reset_handler(struct http_client_ctx *client,
			       enum http_transaction_status status,
			       const struct http_request_ctx *req, struct http_response_ctx *rsp,
			       void *user_data)
{
	ARG_UNUSED(client);
	ARG_UNUSED(user_data);
	if (status != HTTP_SERVER_REQUEST_DATA_FINAL ||
	    !authorize(req, rsp, PKZ_ROLE_OWNER, true)) {
		return 0;
	}
	plant.estop = false;
	rsp->status = HTTP_204_NO_CONTENT;
	rsp->final_chunk = true;
	return 0;
}

static struct http_resource_detail_dynamic estop_reset_detail = {
	.common = {
		.type = HTTP_RESOURCE_TYPE_DYNAMIC,
		.bitmask_of_supported_http_methods = BIT(HTTP_POST),
	},
	.cb = estop_reset_handler,
};

HTTP_RESOURCE_DEFINE(estop_reset_resource, ui_service, "/api/estop-reset", &estop_reset_detail);

int main(void)
{
	double setpoint, band;
	int ret;

	ret = settings_subsys_init();
	if (ret == 0) {
		ret = settings_load();
	}
	if (ret < 0) {
		LOG_ERR("settings: %d", ret);
		return ret;
	}
	ret = pkz_init(&cfg);
	if (ret < 0) {
		LOG_ERR("pkz_init: %d", ret);
		return ret;
	}
	if (!pkz_local_password_is_set()) {
		/* A sample's password; a product sets one at commissioning. */
		(void)pkz_local_password_set("parkeze-sample");
	}
	if (CONFIG_APP_ENROLL_CODE[0] != '\0' && pkz_eui()[0] == '\0') {
		(void)pkz_enroll(CONFIG_APP_ENROLL_CODE);
	}
	http_server_start();

	for (;;) {
		k_sleep(K_SECONDS(1));
		if (pkz_setting_num("setpoint.t", &setpoint) < 0) {
			setpoint = 45.0;
		}
		if (pkz_setting_num("band.t", &band) < 0) {
			band = 2.0;
		}

		k_mutex_lock(&plant_mtx, K_FOREVER);
		/* The chamber warms with the heater on and cools towards 25 C without. */
		plant.t += plant.heater ? 0.15 : (25.0 - plant.t) * 0.005;
		if (plant.mode != MODE_AUTO || plant.estop) {
			plant.heater = false;
		} else if (plant.t < setpoint - band / 2) {
			plant.heater = true;
		} else if (plant.t > setpoint + band / 2) {
			plant.heater = false;
		}
		if (plant.t > setpoint + 10.0 && !plant.estop) {
			struct alarm a = { .name = "overtemp", .bit = 3 };

			plant.estop = true;
			zbus_chan_pub(&alarm_chan, &a, K_NO_WAIT);
		}
		bool reboot = plant.reboot_when_off && !plant.heater;
		k_mutex_unlock(&plant_mtx);

		pkz_report("cham.t", plant.t);
		pkz_report("do.heater", plant.heater);
		pkz_report("sys.mode", plant.mode);
		if (reboot) {
			pkz_ota_reboot();
		}
	}
	return 0;
}
