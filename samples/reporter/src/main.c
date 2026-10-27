/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * A device with a temperature and humidity sensor and a door switch, both
 * simulated here so the sample runs anywhere. Readings go out past their
 * deadband or when their heartbeat is due; while the network is away they
 * wait in the store.
 */

#include <math.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/random/random.h>
#include <zephyr/settings/settings.h>
#include <parkeze/pkz.h>

#include "pkz_manifest_gen.h"

LOG_MODULE_REGISTER(reporter, LOG_LEVEL_INF);

#define DOOR_HELD_S 60

static bool led;

static enum pkz_reason led_set(struct pkz_cmd *cmd, const struct pkz_val *params,
			       struct pkz_writer *data)
{
	(void)pkz_get_bool(params, "on", &led);
	LOG_INF("LED %s, asked by %s", led ? "on" : "off", pkz_cmd_sub(cmd));
	pkz_report("led.on", led);
	pkz_w_bool(data, "on", led);
	return PKZ_OK;
}

PKZ_COMMAND_DEFINE("led.set", &pkz_schema_cmd_led_set, led_set);

/* remote: false in commands.json, so the SDK refuses it before this runs. */
static enum pkz_reason factory_reset(struct pkz_cmd *cmd, const struct pkz_val *params,
				     struct pkz_writer *data)
{
	ARG_UNUSED(params);
	ARG_UNUSED(data);
	LOG_WRN("factory reset by %s", pkz_cmd_sub(cmd));
	return PKZ_OK;
}

PKZ_COMMAND_DEFINE("factory.reset", &pkz_schema_cmd_factory_reset, factory_reset);

static const struct pkz_config cfg = {
	.fw_version = "1.0.0",
};

int main(void)
{
	int64_t door_since = 0;
	bool door = false;
	bool held = false;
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

	if (CONFIG_APP_ENROLL_CODE[0] != '\0' && pkz_eui()[0] == '\0') {
		/* The network may not be up yet: try until it is. */
		while ((ret = pkz_enroll(CONFIG_APP_ENROLL_CODE)) != 0 && ret != -EALREADY) {
			LOG_WRN("enroll: %d, retrying", ret);
			if (ret == -ENOENT || ret == -ETIMEDOUT || ret == -EEXIST) {
				break;
			}
			k_sleep(K_SECONDS(5));
		}
	}

	pkz_report("led.on", led);
	for (uint32_t tick = 0;; tick++) {
		double seconds;
		double t = 21.0 + 3.0 * sin(tick / 120.0) + (sys_rand32_get() % 100) / 500.0;
		double rh = 55.0 + 10.0 * cos(tick / 300.0);

		pkz_report("env.t", t);
		pkz_report("env.rh", rh);

		/* Now and then someone opens the door. */
		if (sys_rand32_get() % 200 == 0) {
			door = !door;
			door_since = k_uptime_get();
			held = false;
			pkz_report("door.open", door);
		}
		if (door && !held && k_uptime_get() - door_since > DOOR_HELD_S * 1000) {
			struct pkz_kv data[] = { PKZ_KV_INT("seconds", DOOR_HELD_S) };

			held = true;
			pkz_event("door.held", PKZ_SEV_WARNING, data, ARRAY_SIZE(data));
		}

		if (pkz_setting_num("sample.seconds", &seconds) < 0) {
			seconds = 5;
		}
		k_sleep(K_SECONDS((int)seconds));
	}
	return 0;
}
