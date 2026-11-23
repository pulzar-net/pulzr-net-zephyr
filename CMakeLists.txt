# Copyright (c) 2026 Parkeze, Inc.
# SPDX-License-Identifier: Apache-2.0

include(${CMAKE_CURRENT_LIST_DIR}/cmake/pkz_manifest.cmake)

if(CONFIG_PARKEZE_NET)
  zephyr_include_directories(include)

  zephyr_library_named(parkeze_net)
  zephyr_library_sources(
    src/auth.c
    src/builtin.c
    src/command.c
    src/core.c
    src/creds.c
    src/enroll.c
    src/event.c
    src/http.c
    src/ota.c
    src/report.c
    src/session.c
    src/settings.c
    src/store.c
    src/value.c
  )
  zephyr_library_sources_ifdef(CONFIG_PKZ_SHELL src/shell.c)
  zephyr_library_sources_ifdef(CONFIG_PKZ_MODBUS_BRIDGE src/modbus.c)
  zephyr_linker_sources(SECTIONS src/commands.ld)

  if(CONFIG_PKZ_HTTPS_CA_FILE)
    set(roots ${CONFIG_PKZ_HTTPS_CA_FILE})
  else()
    set(roots ${CMAKE_CURRENT_LIST_DIR}/certs/https-roots.pem)
  endif()
  set(gen_dir ${CMAKE_CURRENT_BINARY_DIR}/generated)
  zephyr_library_include_directories(${gen_dir})
  generate_inc_file_for_target(parkeze_net ${roots} ${gen_dir}/https_roots.pem.inc)
endif()
