# parkeze-net-zephyr

A Zephyr module that makes an application a Parkeze Net IP device, over the
MQTT 5 binding of device protocol v0.

It is an abstraction layer: it connects the device to the network and knows
nothing about what the device is. What every field, event, command and setting
means, and how it is shown, is the device type's package (`device.json`,
`commands.json`), which reaches Parkeze Net from the device's repository. The
firmware is built from the same files: the generator keeps only the tables the
device runs by and the package hash it reports as `state.package`.

- **Enrollment**: a P-256 key generated in PSA and kept in secure storage, a
  CSR, one HTTPS call with a code from the console. The certificate, the
  broker's CA chain and the assertion key go into the settings subsystem.
  The device is known by the default interface's MAC, the one a gateway's LAN
  sees, so an application with a second port sets the default first.
- **The session**: MQTT 5 over TLS with the device certificate, the EUI as
  client id, the will, keepalive, and backoff across `conn_mgr` interface
  events.
- **Readings**: `pkz_report()` with deadband and heartbeat from `device.json`,
  batched into `up` messages in CBOR.
- **Store and forward**: every `up` and `event` goes through an FCB partition
  the application names, so nothing is lost while the network is away. `seq`
  survives reboots.
- **Events**: `pkz_event()`, and `PKZ_ZBUS_EVENT_LISTENER()` for an application
  already on zbus.
- **State and settings**: retained, republished on change. Settings live in the
  settings subsystem and are checked against the package's schema.
- **Commands**: `PKZ_COMMAND_DEFINE()`. The SDK refuses `remote: false` commands
  and everything while the remote switch is off, before the handler runs, and
  drops requests that expired. Built in: `settings.set`, `ota.offer`,
  `cert.renew`, `cert.install`, `shell.exec`.
- **Firmware**: `ota.offer` downloads in range requests into the secondary slot,
  checks size and SHA-256, and leaves pre-flight, the safe reboot and
  confirmation to the application. MCUboot rolls back an image that is not
  confirmed.
- **The web UI**: `pkz_http_authorize()` takes `X-Parkeze-Assertion` (ES256,
  this device's EUI, unexpired) or the local password, and says which.
- **Shell**: `pkz status`, `pkz enroll <code>`, `pkz send <field> <value>`.

## Using it

Add the module to the application's `west.yml`, then:

```cmake
# CMakeLists.txt: generates the tables from the package's files at build time
pkz_manifest(DEVICE package/device.json COMMANDS package/commands.json)
```

```dts
/* The store: the partition labelled pkz_store_partition, or a chosen one. */
/ { chosen { parkeze,store-partition = &pkz_store_partition; }; };
```

```c
#include <parkeze/pkz.h>
#include "pkz_manifest_gen.h"

static enum pkz_reason mode_set(struct pkz_cmd *cmd, const struct pkz_val *params,
				struct pkz_writer *data)
{
	char mode[8];

	pkz_get_str(params, "mode", mode, sizeof(mode));
	/* ... */
	pkz_w_str(data, "mode", mode);
	return PKZ_OK;
}
PKZ_COMMAND_DEFINE("mode.set", &pkz_schema_cmd_mode_set, mode_set);

int main(void)
{
	static const struct pkz_config cfg = { .fw_version = "1.0.0" };

	settings_subsys_init();
	settings_load();
	pkz_init(&cfg);
	for (;;) {
		pkz_report("cham.t", read_temperature());
		k_sleep(K_SECONDS(5));
	}
}
```

Give mbedTLS a heap of 65536 bytes (`CONFIG_MBEDTLS_ENABLE_HEAP`,
`CONFIG_MBEDTLS_HEAP_SIZE`) with 4096-byte records each way
(`CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN`, `_OUT_CONTENT_LEN`): the session and a
firmware download over HTTPS beside it. 32768 is the least that builds; it
covers the session alone.

On the settings file backend (LittleFS), compacting the settings file holds
two files open, and enrollment writes enough to compact. Zephyr sizes LittleFS's
file-cache heap as `CONFIG_FS_LITTLEFS_NUM_FILES` caches of
`CONFIG_FS_LITTLEFS_CACHE_SIZE` (64) bytes, so an fstab `cache-size` larger
than that leaves fewer files than configured, and the compaction fails with
`-ENOMEM`. Set `CONFIG_FS_LITTLEFS_CACHE_SIZE` to the fstab's cache size, or
`CONFIG_FS_LITTLEFS_FC_HEAP_SIZE` explicitly.

`west pkz manifest` runs the generator by hand. Params checks cover the part of
JSON Schema the device models (types, string enums, bounds, `maxLength`,
`required`, nested objects, arrays' `items`, `minItems` and `maxItems`); the
network checks the whole schema before it sends a command.

## Samples

- `samples/reporter`: a few readings, an event, a command and a `remote: false`
  one, store and forward.
- `samples/controller`: commands, settings, alarms from zbus, firmware updates
  through MCUboot (sysbuild on the Opta), and a web UI behind the assertion check.

Both build for `native_sim` and `arduino_opta/stm32h747xx/m7`:

```bash
west build -b arduino_opta/stm32h747xx/m7 --sysbuild parkeze-net-zephyr/samples/controller
```

On `native_sim` the samples use the host's own sockets and the local stack from
parkeze.net (`docker compose up`): enrollment at `http://localhost:5049`.

## Tests

`tests/sdk` (ztest): deadband and heartbeat, batching, CBOR against an
independent encoder's bytes, the command refusal rules, the assertion check
against a fixed test key, settings, the store and `seq` across a reboot. CI runs
them on `native_sim`; locally they also run in QEMU:

```bash
west build -b mps2/an385 parkeze-net-zephyr/tests/sdk -t run
```

`scripts/tests` (pytest) covers the manifest generator.

## License

Apache-2.0. Copyright Parkeze, Inc.
