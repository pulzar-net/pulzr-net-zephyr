---
title: "Tests"
description: "The ztest suite and the manifest generator tests, on native_sim and in QEMU."
---


`tests/sdk` (ztest): deadband and heartbeat, batching, CBOR against an
independent encoder's bytes, the command refusal rules, the assertion check
against a fixed test key, settings, the store and `seq` across a reboot. The
`parkeze.sdk.modbus` case adds the Modbus bridge against Zephyr's own Modbus
server: RTU over two emulated UARTs wired to each other, Modbus TCP on
loopback. CI runs them on `native_sim`; locally they also run in QEMU:

```bash
west build -b mps2/an385 pulzr-net-zephyr/tests/sdk -t run
```

`scripts/tests` (pytest) covers the manifest generator.
