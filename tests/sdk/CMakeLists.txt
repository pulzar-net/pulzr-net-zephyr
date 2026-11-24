# Copyright (c) 2026 Parkeze, Inc.
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pkz_sdk_tests)

target_sources(app PRIVATE
  src/main.c
  src/test_report.c
  src/test_value.c
  src/test_command.c
  src/test_assertion.c
  src/test_store.c
  src/test_creds.c
  src/test_http_auth.c
  src/test_tls.c
  src/test_announce.c
)
target_sources_ifdef(CONFIG_PKZ_MODBUS_BRIDGE app PRIVATE src/test_modbus.c)
# The suites reach into the SDK's internals.
target_include_directories(app PRIVATE ${ZEPHYR_PARKEZE_NET_ZEPHYR_MODULE_DIR}/src)
zephyr_linker_sources(SECTIONS sections-rom.ld)
pkz_manifest(DEVICE package/device.json COMMANDS package/commands.json)
