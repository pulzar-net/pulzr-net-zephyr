# Copyright (c) 2026 Parkeze, Inc.
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pkz_controller)

target_sources(app PRIVATE src/main.c)
pkz_manifest(DEVICE package/device.json COMMANDS package/commands.json)
zephyr_linker_sources(SECTIONS sections-rom.ld)
