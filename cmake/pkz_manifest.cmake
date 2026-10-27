# Copyright (c) 2026 Parkeze, Inc.
# SPDX-License-Identifier: Apache-2.0

# pkz_manifest(DEVICE <device.json> [COMMANDS <commands.json>])
#
# Generates the SDK's tables from a package's files at build time and adds
# them to the application, so the JSON stays the one source.
function(pkz_manifest)
  cmake_parse_arguments(PKZ "" "DEVICE;COMMANDS" "" ${ARGN})
  if(NOT PKZ_DEVICE)
    message(FATAL_ERROR "pkz_manifest: DEVICE <device.json> is required")
  endif()
  get_filename_component(device ${PKZ_DEVICE} ABSOLUTE)
  set(args --device ${device})
  set(deps ${device})
  if(PKZ_COMMANDS)
    get_filename_component(commands ${PKZ_COMMANDS} ABSOLUTE)
    list(APPEND args --commands ${commands})
    list(APPEND deps ${commands})
  endif()

  set(script ${ZEPHYR_PARKEZE_NET_ZEPHYR_MODULE_DIR}/scripts/pkz_manifest.py)
  set(out ${CMAKE_CURRENT_BINARY_DIR}/pkz_manifest)
  add_custom_command(
    OUTPUT ${out}/pkz_manifest_gen.c ${out}/pkz_manifest_gen.h
    COMMAND ${PYTHON_EXECUTABLE} ${script} ${args} --out-dir ${out}
    DEPENDS ${deps} ${script}
    COMMENT "Generating the Parkeze Net manifest"
  )
  target_sources(app PRIVATE ${out}/pkz_manifest_gen.c)
  target_include_directories(app PRIVATE ${out})
endfunction()
