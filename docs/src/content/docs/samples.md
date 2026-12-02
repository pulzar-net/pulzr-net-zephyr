---
title: "Samples"
description: "The reporter, Modbus bridge and controller samples, for native_sim and the Arduino Opta."
---


- `samples/reporter`: a few readings, an event, a command and a `remote: false`
  one, store and forward.
- `samples/modbus-bridge`: the Modbus bridge with a default configuration.
- `samples/controller`: commands, settings, alarms from zbus, firmware updates
  through MCUboot (sysbuild on the Opta), and a web UI behind the assertion check.

All three build for `native_sim` and `arduino_opta/stm32h747xx/m7`:

```bash
west build -b arduino_opta/stm32h747xx/m7 --sysbuild pulzr-net-zephyr/samples/controller
```

On `native_sim` the samples use the host's own sockets and a network stack on the
same machine: enrollment at `http://localhost:5049`.
