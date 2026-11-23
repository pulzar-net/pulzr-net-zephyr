/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * A device that reports the Modbus units on its own buses to Pulzr as adapter
 * dev-<EUI>, the way a PulzrOS gateway's pulzr-edge does. What to poll is the
 * bridge's configuration: the default below until Pulzr sends one with the
 * modbus.config command, which is kept across reboots.
 */

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/settings/settings.h>
#include <parkeze/pkz.h>

LOG_MODULE_REGISTER(modbus_bridge, LOG_LEVEL_INF);

/* An illustrative meter: unit 1 on the RS-485 port, or on Modbus TCP on native_sim. */
#if DT_NODE_EXISTS(DT_NODELABEL(usart3))
#define BUS "{\"id\":\"rs485-0\",\"kind\":\"rtu\",\"serial\":\"modbus0\",\"baud\":9600,"
#else
#define BUS "{\"id\":\"lan-0\",\"kind\":\"tcp\",\"address\":\"127.0.0.1:1502\","
#endif

static const char modbus[] =
	"{\"buses\":[" BUS "\"units\":[{\"id\":1,\"map\":{\"schema\":0,"
	"\"model\":\"example-energy-meter\",\"poll_interval\":10,\"heartbeat\":300,\"fields\":["
	"{\"id\":\"voltage\",\"function\":4,\"address\":0,\"type\":\"f32\",\"deadband\":0.5},"
	"{\"id\":\"power\",\"function\":4,\"address\":4,\"type\":\"f32\",\"deadband\":10},"
	"{\"id\":\"energy\",\"function\":4,\"address\":6,\"type\":\"u32\",\"word_order\":\"little\","
	"\"scale\":0.01,\"heartbeat\":900,\"poll_interval\":60},"
	"{\"id\":\"report_period\",\"function\":3,\"address\":100,\"type\":\"u16\","
	"\"writable\":true,\"min\":1,\"max\":3600}"
	"]}}]}]}";

static const struct pkz_config cfg = {
	.fw_version = "1.0.0",
	.modbus = modbus,
};

int main(void)
{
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
		while ((ret = pkz_enroll(CONFIG_APP_ENROLL_CODE)) != 0 && ret != -EALREADY) {
			LOG_WRN("enroll: %d, retrying", ret);
			if (ret == -ENOENT || ret == -ETIMEDOUT || ret == -EEXIST) {
				break;
			}
			k_sleep(K_SECONDS(5));
		}
	}
	return 0;
}
