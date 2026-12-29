# SecureCAN PQ firmware: one code base, one program per node.
#
#   cmake --preset firmware            (run in this directory)
#   cmake --build --preset firmware    -> build/boot_a/b.elf         bootloader
#                                         build/securecan_a/b.elf    the firmware; .bin for tools/update.py
#                                         build/bench_a.elf          node A with the BRAKE command, for tests
#                                         build/noconfirm_a/b.elf    never confirm themselves, for tests
#                                         build/can_loopback.elf, link_a/b.elf, isotp_a/b.elf, crypto_test.elf, mlkem_test.elf
#
# Bootloader and firmware go onto a board with tools/install.py, later firmware with tools/update.py. The programs
# in the last line need no bootloader and overwrite it: run tools/install.py afterwards.
#
# NODE_ROLE selects what to build: "A;B" (default), "A" or "B".
# SECURECAN_XKCP_KECCAK: ON (default) or OFF, the Keccak of ML-KEM in XKCP's assembly or in mlkem-native's portable C.
# The preset "portable" sets it to OFF and builds in build-portable/.
#
# The CubeMX2 output in cubemx/securecan_cmake is compiled from here and never edited. Its own
# CMake files are not used: they take whichever compiler is on PATH and build only one program.
cmake_minimum_required(VERSION 3.21)

if(NOT CMAKE_TOOLCHAIN_FILE)
  set(CMAKE_TOOLCHAIN_FILE ${CMAKE_CURRENT_LIST_DIR}/cmake/arm-none-eabi.cmake)
endif()
project(securecan C ASM)

set(NODE_ROLE "A;B" CACHE STRING "Node roles to build: A;B, A or B")
if(NOT NODE_ROLE)
  message(FATAL_ERROR "NODE_ROLE is empty: use A;B, A or B.")
endif()

option(SECURECAN_XKCP_KECCAK "Keccak of ML-KEM from XKCP; OFF: mlkem-native's portable C" ON)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_EXECUTABLE_SUFFIX .elf)
add_compile_options($<$<COMPILE_LANGUAGE:C>:-O2> $<$<COMPILE_LANGUAGE:C>:-fstack-usage> -g3 --specs=nano.specs)

# --- CubeMX2 output: startup, HAL drivers and generated initialisation ---
set(CUBE ${CMAKE_CURRENT_LIST_DIR}/cubemx/securecan_cmake)
set(CUBE_DEVICE ${CUBE}/user_modifiable/Device/STM32C562RET6)
# Component switches CubeMX2 writes for this configuration, e.g. the one that enables the HSE.
set(CUBE_CONFIG ${CUBE}/user_modifiable/_debug_GCC_NUCLEO-C562RE)
if(NOT EXISTS ${CUBE}/generated/hal/mx_system.c)
  message(FATAL_ERROR "No generated code in ${CUBE}: generate it from cubemx/securecan.ioc2 first.")
endif()

file(GLOB cube_generated CONFIGURE_DEPENDS ${CUBE}/generated/hal/mx_*.c)
# HAL drivers in use. After enabling another peripheral in CubeMX2, add its driver here.
set(cube_hal "")
foreach(driver
    "" _aes _cortex _dma _fdcan _flash_itf _gpio _hash _icache _pwr _q _rcc _rng _tim _uart)
  list(APPEND cube_hal ${CUBE}/stm32c5xx_drivers/hal/stm32c5xx_hal${driver}.c)
endforeach()

add_library(cube OBJECT
  ${cube_generated}
  ${cube_hal}
  ${CUBE_DEVICE}/startup_stm32c562xx.c
  ${CUBE_DEVICE}/system_stm32c5xx.c
  ${CUBE}/utilities/syscalls/syscalls.c
  ${CUBE}/utilities/syscalls/sysmem.c)
set_target_properties(cube PROPERTIES C_EXTENSIONS ON)
target_compile_definitions(cube PUBLIC STM32C562xx _RTE_)
# SYSTEM: our warning rules apply to our code, not to ST's headers.
target_include_directories(cube SYSTEM PUBLIC
  ${CUBE}/generated/hal
  ${CUBE}/arch/cmsis/CMSIS/Core/Include
  ${CUBE}/stm32c5xx_dfp/Include
  ${CUBE}/stm32c5xx_drivers/hal
  ${CUBE}/stm32c5xx_drivers/ll
  ${CUBE}/stm32c5xx_drivers/timebases)
target_compile_options(cube PUBLIC
  "SHELL:-include ${CUBE_CONFIG}/Pre_Include_Global.h"
  "SHELL:-include ${CUBE_CONFIG}/RTE_Components.h")

# ST's linker script reserves 1 KB of stack, and the start-up code makes the core enforce it.
# ML-KEM needs over 20 KB, so link with copies that differ in that size and in the place in flash.
set(ST_LINKER_SCRIPT ${CUBE_DEVICE}/stm32c562xe_flash.ld)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${ST_LINKER_SCRIPT})
file(READ ${ST_LINKER_SCRIPT} script)
string(REGEX REPLACE "STACK_SIZE = 0x[0-9A-Fa-f]+;" "STACK_SIZE = 0xA000;" script "${script}")
if(NOT script MATCHES "STACK_SIZE = 0xA000;")
  message(FATAL_ERROR "No STACK_SIZE line in ${ST_LINKER_SCRIPT}")
endif()
# The last 64 bytes of RAM carry a few numbers through a reset (app/boot_info.h).
string(REPLACE "org = 0x20000000, len = 0x20000" "org = 0x20000000, len = 0x1FFC0" script "${script}")
if(NOT script MATCHES "len = 0x1FFC0")
  message(FATAL_ERROR "No RAM line as expected in ${ST_LINKER_SCRIPT}")
endif()
# The stack goes to the start of RAM. Behind our data its upper end would lie in the second RAM block, SRAM2,
# where X25519 was measured to take 19 % longer.
string(REGEX MATCH "  \\.stack \\(NOLOAD\\) :[^}]*} > RAM\r?\n" stack "${script}")
string(REPLACE "${stack}" "" script "${script}")
string(REPLACE "  .data :" "${stack}\n  .data :" script "${script}")
if(NOT stack OR NOT script MATCHES "__StackTop = .*\\.data :")
  message(FATAL_ERROR "No .stack section as expected in ${ST_LINKER_SCRIPT}")
endif()
# linker_script(<name> <start> <length>): the pages are listed in app/port_flash.h.
function(linker_script name start length)
  string(REPLACE "org = 0x8000000, len = 0x80000" "org = ${start}, len = ${length}" text "${script}")
  if(NOT text MATCHES "org = ${start}, len = ${length}")
    message(FATAL_ERROR "No ROM line as expected in ${ST_LINKER_SCRIPT}")
  endif()
  file(CONFIGURE OUTPUT ${CMAKE_BINARY_DIR}/${name}.ld CONTENT "${text}" @ONLY)
endfunction()
linker_script(boot 0x8000000 0x3F80)  # Ends below the trust anchor for firmware
linker_script(image 0x8006000 0x30000) # The slot, behind the page with the manifest
linker_script(bench 0x8000000 0x36000) # Ends below the log, the trust anchor and the key slots
linker_script(crypto 0x8000000 0x16000) # Ends below the test vectors of crypto_test

# --- Our programs ---
# firmware_program(<name> <linker script> <sources...>): links them with the board code and the shared modules.
function(firmware_program name script)
  set(LINKER_SCRIPT ${CMAKE_BINARY_DIR}/${script}.ld)
  add_executable(${name}
    ${ARGN}
    app/board.c
    app/link_test.c
    app/port_can.c
    app/port_uart.c
    lib/can_link/can_link.c
    lib/metrics/metrics.c
    lib/telemetry/telemetry.c)
  set_target_properties(${name} PROPERTIES
    C_EXTENSIONS OFF
    LINK_DEPENDS ${LINKER_SCRIPT})
  target_include_directories(${name} PRIVATE app lib/can_link lib/metrics lib/telemetry)
  target_compile_options(${name} PRIVATE -Wall -Wextra -Werror)
  target_link_libraries(${name} PRIVATE cube)
  target_link_options(${name} PRIVATE
    -T${LINKER_SCRIPT}
    -Wl,--gc-sections -Wl,-Map=${name}.map -Wl,--print-memory-usage
    -static --specs=nano.specs --specs=nosys.specs)
endfunction()

include(lib/mlkem/mlkem.cmake)
if(SECURECAN_XKCP_KECCAK)
  mlkem_add_library(mlkem XKCP)
else()
  mlkem_add_library(mlkem)
endif()
include(lib/x25519/x25519.cmake)
x25519_add_library(x25519)

foreach(role IN LISTS NODE_ROLE)
  if(NOT role MATCHES "^[AB]$")
    message(FATAL_ERROR "NODE_ROLE must be A;B, A or B, not '${role}'.")
  endif()
  string(TOLOWER ${role} node)
  # The same sources for the released firmware and for the test images.
  set(images securecan_${node} noconfirm_${node})
  if(node STREQUAL "a")
    list(APPEND images bench_a)
  endif()
  foreach(image IN LISTS images)
    firmware_program(${image} image
      app/main.c
      app/node_${node}.c
      $<$<STREQUAL:${node},a>:app/attack.c>
      $<$<STREQUAL:${node},b>:app/fail_safe.c>
      app/port_cli.c
      app/port_crypto.c
      app/port_flash.c
      app/port_image.c
      app/port_nvm.c
      lib/cli/cli.c
      lib/cli/parse.c
      lib/cmac_hw/cmac_hw.c
      lib/cmac_sw/aes256_sw.c
      lib/cmac_sw/cmac_sw.c
      lib/freshness/freshness.c
      lib/handshake/handshake.c
      lib/image/image.c
      lib/isotp/isotp.c
      lib/kdf/kdf.c
      lib/lms/anchor.c
      lib/lms/lms.c
      lib/nvm/nvm.c
      lib/nvm/prov.c
      lib/rotate/rotate.c
      lib/secoc/secoc.c
      lib/trng/trng.c
      lib/update/update.c)
    target_include_directories(${image} PRIVATE
      lib/cli lib/cmac lib/cmac_hw lib/cmac_sw lib/freshness lib/handshake lib/image lib/isotp lib/kdf lib/lms
      lib/nvm lib/rotate lib/secmem lib/secoc lib/trng lib/update)
    target_link_libraries(${image} PRIVATE mlkem x25519)
    add_custom_command(TARGET ${image} POST_BUILD
      COMMAND ${CMAKE_OBJCOPY} -O binary $<TARGET_FILE:${image}> ${CMAKE_BINARY_DIR}/${image}.bin)
  endforeach()
  target_compile_definitions(noconfirm_${node} PRIVATE SECURECAN_NO_CONFIRM)
  if(node STREQUAL "a")
    target_compile_definitions(bench_a PRIVATE SECURECAN_BENCH)
  endif()

  firmware_program(boot_${node} boot
    boot/boot_main.c
    app/port_crypto.c
    app/port_flash.c
    app/port_image.c
    lib/boot/boot.c
    lib/image/image.c
    lib/kdf/kdf.c
    lib/lms/anchor.c
    lib/lms/lms.c)
  target_include_directories(boot_${node} PRIVATE
    lib/boot lib/cmac lib/cmac_hw lib/image lib/kdf lib/lms lib/secmem lib/trng)
  target_compile_definitions(boot_${node} PRIVATE NODE_ROLE_${role})
  target_compile_options(boot_${node} PRIVATE -Os)
  add_custom_command(TARGET boot_${node} POST_BUILD
    COMMAND ${CMAKE_OBJCOPY} -O binary $<TARGET_FILE:boot_${node}> ${CMAKE_BINARY_DIR}/boot_${node}.bin)
  # Phase 2 link test. Run it with tools/link_test.py.
  firmware_program(link_${node} bench app/link_main.c)
  target_compile_definitions(link_${node} PRIVATE NODE_ROLE_${role})
  # ISO-TP transfer test. Run it with tools/isotp_test.py.
  firmware_program(isotp_${node} bench app/isotp_main.c lib/isotp/isotp.c)
  target_include_directories(isotp_${node} PRIVATE lib/isotp)
  target_compile_definitions(isotp_${node} PRIVATE NODE_ROLE_${role})
endforeach()

# Bring-up: FDCAN internal loopback on one board.
firmware_program(can_loopback bench app/loopback_main.c)

# Crypto: known-answer tests and benchmarks on one board. Run it with tools/crypto_test.py.
set(TESTS ${CMAKE_CURRENT_LIST_DIR}/../tests)
firmware_program(crypto_test crypto
  app/crypto_main.c
  app/port_crypto.c
  lib/cmac_hw/cmac_hw.c
  lib/cmac_sw/aes256_sw.c
  lib/cmac_sw/cmac_sw.c
  lib/kdf/kdf.c
  lib/lms/lms.c
  lib/sha256_sw/sha256_sw.c
  lib/trng/trng.c
  ${TESTS}/common/check_cmac.c
  ${TESTS}/common/check_hash.c
  ${TESTS}/common/check_x25519.c)
target_include_directories(crypto_test PRIVATE
  lib/cmac lib/cmac_hw lib/cmac_sw lib/kdf lib/lms lib/secmem lib/sha256_sw lib/trng ${TESTS}/common ${TESTS}/vectors
  ${MLKEM_NATIVE_ROOT}/mlkem ${MLKEM_NATIVE_ROOT}/test/test_vectors)
target_compile_definitions(crypto_test PRIVATE MLK_CONFIG_FILE="mlkem_config.h")
target_link_libraries(crypto_test PRIVATE mlkem x25519)

# ML-KEM with XKCP's Keccak against portable C on one board. Run it with tools/mlkem_test.py. Both libraries are
# linked, whatever SECURECAN_XKCP_KECCAK says; the portable one gets other names.
mlkem_add_library(mlkem_xkcp XKCP)
mlkem_add_library(mlkem_portable)
target_compile_options(mlkem_portable PRIVATE "SHELL:-include ${CMAKE_CURRENT_LIST_DIR}/app/mlkem_portable_names.h")
firmware_program(mlkem_test bench
  app/mlkem_main.c
  app/mlkem_check.c
  app/mlkem_probe.c
  app/port_cli.c
  app/port_crypto.c
  lib/trng/trng.c)
target_include_directories(mlkem_test PRIVATE
  lib/cli lib/cmac lib/cmac_hw lib/kdf lib/mlkem lib/secmem lib/trng ${MLKEM_NATIVE_ROOT}/mlkem)
target_compile_definitions(mlkem_test PRIVATE MLK_CONFIG_FILE="mlkem_config.h" MLKEM_XKCP)
target_link_libraries(mlkem_test PRIVATE mlkem_xkcp mlkem_portable)
