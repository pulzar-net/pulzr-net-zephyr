/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Firmware updates (protocol section 9). ota.offer starts a download into the
 * secondary slot, in range requests so a dropped link resumes where it
 * stopped. The size and SHA-256 are checked, the application's pre-flight
 * hook decides, and its install hook reboots when it is safe. MCUboot runs the
 * new image once; it is kept when confirmed, else rolled back. The phase is in
 * the settings so state.ota can say what happened across the reboot.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/logging/log.h>
#include <zephyr/settings/settings.h>

#include "internal.h"

#ifdef CONFIG_PKZ_OTA
#include <zephyr/dfu/flash_img.h>
#include <zephyr/dfu/mcuboot.h>
#include <zephyr/net/http/parser_url.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/reboot.h>
#endif

LOG_MODULE_DECLARE(pkz, CONFIG_PKZ_LOG_LEVEL);

static const char *const phase_names[] = {
	[PKZ_OTA_NONE] = "",
	[PKZ_OTA_DOWNLOADING] = "downloading",
	[PKZ_OTA_STAGED] = "staged",
	[PKZ_OTA_INSTALLING] = "installing",
	[PKZ_OTA_CONFIRMED] = "confirmed",
	[PKZ_OTA_ROLLED_BACK] = "rolled_back",
	[PKZ_OTA_FAILED] = "failed",
};

/* What survives a reboot. */
struct ota_kept {
	char version[48];
	uint8_t phase;
};

static struct {
	struct ota_kept kept;
	float progress;
	char error[64];
} ota;

static int ota_set(const char *name, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	ssize_t n = read_cb(cb_arg, &ota.kept, MIN(len, sizeof(ota.kept)));

	ota.kept.version[sizeof(ota.kept.version) - 1] = '\0';
	return n < 0 ? n : 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(pkz_ota, "pkz/ota", NULL, ota_set, NULL, NULL);

bool pkz_ota_encode(struct pkz_writer *w)
{
	if (ota.kept.phase == PKZ_OTA_NONE) {
		return false;
	}
	pkz_w_map_open(w, "ota");
	pkz_w_str(w, "version", ota.kept.version);
	pkz_w_str(w, "phase", phase_names[ota.kept.phase]);
	pkz_w_num(w, "progress", ota.progress);
	ota.error[0] != '\0' ? pkz_w_str(w, "error", ota.error) : pkz_w_null(w, "error");
	pkz_w_map_close(w);
	return true;
}

#ifdef CONFIG_PKZ_OTA

#define SLOT1_ID PARTITION_ID(slot1_partition)

static void set_phase(enum pkz_ota_phase phase, const char *error)
{
	ota.kept.phase = phase;
	strncpy(ota.error, error != NULL ? error : "", sizeof(ota.error) - 1);
	if (phase != PKZ_OTA_DOWNLOADING) {
		(void)settings_save_one("pkz/ota", &ota.kept, sizeof(ota.kept));
	}
	LOG_INF("ota %s: %s %s", ota.kept.version, phase_names[phase], ota.error);
	pkz_signal(PKZ_F_STATE);
}

static struct {
	char url[256];
	char host[64];
	char path[160];
	uint16_t port;
	bool tls;
	size_t size;
	uint8_t sha256[32];
	size_t got;
	struct flash_img_context img;
	bool running;
} dl;

K_THREAD_STACK_DEFINE(ota_stack, CONFIG_PKZ_OTA_STACK_SIZE);
static struct k_thread ota_thread;

void pkz_ota_boot(void)
{
	const char *fw = pkz_cfg()->fw_version;

	if (ota.kept.phase != PKZ_OTA_INSTALLING) {
		return;
	}
	if (fw == NULL || strcmp(fw, ota.kept.version) != 0) {
		/* MCUboot put the old image back. */
		set_phase(PKZ_OTA_ROLLED_BACK, "the new image did not confirm");
	} else if (boot_is_img_confirmed()) {
		set_phase(PKZ_OTA_CONFIRMED, NULL);
	}
	ota.progress = 1.0f;
}

int pkz_ota_confirm(void)
{
	int ret;

	if (boot_is_img_confirmed()) {
		return 0;
	}
	ret = boot_write_img_confirmed();
	if (ret == 0 && ota.kept.phase == PKZ_OTA_INSTALLING) {
		set_phase(PKZ_OTA_CONFIRMED, NULL);
	}
	return ret;
}

void pkz_ota_on_connect(void)
{
	if (IS_ENABLED(CONFIG_PKZ_OTA_CONFIRM_ON_CONNECT) && !boot_is_img_confirmed()) {
		(void)pkz_ota_confirm();
	}
}

void pkz_ota_reboot(void)
{
	static atomic_t rebooting;

	if (ota.kept.phase != PKZ_OTA_STAGED || !atomic_cas(&rebooting, 0, 1)) {
		LOG_WRN("nothing staged");
		return;
	}
	if (boot_request_upgrade(BOOT_UPGRADE_TEST) < 0) {
		set_phase(PKZ_OTA_FAILED, "could not mark the image for test");
		atomic_clear(&rebooting);
		return;
	}
	set_phase(PKZ_OTA_INSTALLING, NULL);
	/* The SDK thread says offline and closes the session; then reboot. */
	pkz_shutdown();
	sys_reboot(SYS_REBOOT_WARM);
}

static int on_body(void *user, const uint8_t *data, size_t len)
{
	float before = ota.progress;
	int ret;

	ARG_UNUSED(user);
	if (dl.got + len > dl.size) {
		return -EFBIG;
	}
	ret = flash_img_buffered_write(&dl.img, data, len, false);
	if (ret < 0) {
		return ret;
	}
	dl.got += len;
	ota.progress = (float)dl.got / (float)dl.size;
	/* state.ota every 5%, not on every packet. */
	if ((int)(ota.progress * 20) != (int)(before * 20)) {
		pkz_signal(PKZ_F_STATE);
	}
	return 0;
}

static int fetch_range(void)
{
	char range[48];
	const char *headers[] = {range, NULL};
	size_t end = MIN(dl.got + CONFIG_PKZ_OTA_CHUNK, dl.size) - 1;
	size_t start = dl.got;
	struct pkz_http h = {
		.method = "GET",
		.host = dl.host,
		.port = dl.port,
		.tls = dl.tls,
		.path = dl.path,
		.headers = headers,
		.on_body = on_body,
		.timeout_ms = 30000,
	};
	int ret;

	snprintf(range, sizeof(range), "Range: bytes=%zu-%zu\r\n", start, end);
	ret = pkz_http_do(&h);
	if (ret < 0) {
		return ret;
	}
	if (h.status != 206 && !(h.status == 200 && start == 0)) {
		LOG_ERR("firmware: HTTP %d", h.status);
		return h.status == 404 || h.status == 410 ? -ENOENT : -EIO;
	}
	return dl.got > start ? 0 : -EIO;
}

static void download(void *a, void *b, void *c)
{
	struct flash_img_check check = {.match = dl.sha256, .clen = dl.size};
	const char *why = NULL;
	int tries = 0;
	int ret;

	ARG_UNUSED(a);
	ARG_UNUSED(b);
	ARG_UNUSED(c);

	ret = flash_img_init(&dl.img);
	while (ret == 0 && dl.got < dl.size) {
		ret = fetch_range();
		if (ret == -EIO || ret == -ETIMEDOUT || ret == -ECONNRESET ||
		    ret == -EHOSTUNREACH || ret == -ECONNREFUSED) {
			/* A dropped link: resume from what arrived. */
			if (++tries <= 10) {
				LOG_WRN("firmware: %d at %zu, retrying", ret, dl.got);
				k_sleep(K_SECONDS(5 * tries));
				ret = 0;
			}
		} else if (ret == 0) {
			tries = 0;
		}
	}
	if (ret == 0) {
		ret = flash_img_buffered_write(&dl.img, NULL, 0, true);
	}
	if (ret < 0) {
		set_phase(PKZ_OTA_FAILED, "download failed");
		goto out;
	}
	if (flash_img_bytes_written(&dl.img) != dl.size ||
	    flash_img_check(&dl.img, &check, SLOT1_ID) != 0) {
		set_phase(PKZ_OTA_FAILED, "size or sha256 mismatch");
		goto out;
	}
	if (pkz_cfg()->ota != NULL && pkz_cfg()->ota->preflight != NULL &&
	    pkz_cfg()->ota->preflight(ota.kept.version, &why) < 0) {
		set_phase(PKZ_OTA_FAILED, why != NULL ? why : "refused by pre-flight");
		goto out;
	}
	set_phase(PKZ_OTA_STAGED, NULL);
	dl.running = false;
	if (pkz_cfg()->ota != NULL && pkz_cfg()->ota->install != NULL) {
		pkz_cfg()->ota->install(ota.kept.version);
	} else {
		pkz_ota_reboot();
	}
	return;
out:
	dl.running = false;
}

static int parse_url(const char *url)
{
	struct http_parser_url u;
	size_t n;

	http_parser_url_init(&u);
	if (http_parser_parse_url(url, strlen(url), 0, &u) != 0 ||
	    !(u.field_set & BIT(UF_SCHEMA)) || !(u.field_set & BIT(UF_HOST)) ||
	    !(u.field_set & BIT(UF_PATH))) {
		return -EINVAL;
	}
	dl.tls = u.field_data[UF_SCHEMA].len == 5 &&
		 strncmp(&url[u.field_data[UF_SCHEMA].off], "https", 5) == 0;
	/* Plain HTTP only where enrollment is plain too: the local stack. */
	if (!dl.tls && IS_ENABLED(CONFIG_PKZ_NET_TLS)) {
		return -EINVAL;
	}
	n = u.field_data[UF_HOST].len;
	if (n >= sizeof(dl.host)) {
		return -EINVAL;
	}
	memcpy(dl.host, &url[u.field_data[UF_HOST].off], n);
	dl.host[n] = '\0';
	dl.port = (u.field_set & BIT(UF_PORT)) ? u.port : (dl.tls ? 443 : 80);
	n = strlen(&url[u.field_data[UF_PATH].off]);
	if (n >= sizeof(dl.path)) {
		return -EINVAL;
	}
	strcpy(dl.path, &url[u.field_data[UF_PATH].off]);
	return 0;
}

static const struct pkz_schema_prop offer_props[] = {
	{ .name = "url", .type = PKZ_T_STRING, .required = true, .max_len = 255 },
	{ .name = "size", .type = PKZ_T_INT, .required = true, .has_min = true, .min = 1 },
	{ .name = "sha256", .type = PKZ_T_STRING, .required = true, .max_len = 64 },
	{ .name = "version", .type = PKZ_T_STRING, .required = true, .max_len = 47 },
};
static const struct pkz_schema offer_schema = {
	.props = offer_props,
	.n_props = ARRAY_SIZE(offer_props),
};

static enum pkz_reason ota_offer(struct pkz_cmd *cmd, const struct pkz_val *params,
				 struct pkz_writer *data)
{
	char hex[65];
	double size;

	ARG_UNUSED(data);
	if (dl.running) {
		pkz_cmd_detail(cmd, "a download is under way");
		return PKZ_BUSY;
	}
	(void)pkz_get_num(params, "size", &size);
	if (pkz_get_str(params, "url", dl.url, sizeof(dl.url)) < 0 || parse_url(dl.url) < 0) {
		pkz_cmd_detail(cmd, "url");
		return PKZ_INVALID;
	}
	if (pkz_get_str(params, "sha256", hex, sizeof(hex)) != 64 ||
	    hex2bin(hex, 64, dl.sha256, sizeof(dl.sha256)) != sizeof(dl.sha256)) {
		pkz_cmd_detail(cmd, "sha256");
		return PKZ_INVALID;
	}
	if (size > PARTITION_SIZE(slot1_partition)) {
		pkz_cmd_detail(cmd, "larger than the update slot");
		return PKZ_INVALID;
	}
	(void)pkz_get_str(params, "version", ota.kept.version, sizeof(ota.kept.version));

	dl.size = (size_t)size;
	dl.got = 0;
	dl.running = true;
	ota.progress = 0.0f;
	set_phase(PKZ_OTA_DOWNLOADING, NULL);
	k_thread_create(&ota_thread, ota_stack, K_THREAD_STACK_SIZEOF(ota_stack), download, NULL,
			NULL, NULL, CONFIG_PKZ_THREAD_PRIORITY + 1, 0, K_NO_WAIT);
	k_thread_name_set(&ota_thread, "pkz_ota");
	return PKZ_OK;
}

PKZ_COMMAND_DEFINE("ota.offer", &offer_schema, ota_offer);

#else /* !CONFIG_PKZ_OTA: no update slot, so no ota.offer and nothing to confirm. */

void pkz_ota_boot(void)
{
}

void pkz_ota_on_connect(void)
{
}

int pkz_ota_confirm(void)
{
	return -ENOTSUP;
}

void pkz_ota_reboot(void)
{
}

#endif /* CONFIG_PKZ_OTA */
