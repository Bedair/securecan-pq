# SecureCAN PQ firmware: one code base, one program per node.
#
#   cmake --preset firmware            (run in this directory)
#   cmake --build --preset firmware    -> build/securecan_a.elf, securecan_b.elf, can_loopback.elf
#
# NODE_ROLE selects what to build: "A;B" (default), "A" or "B".
#
# The CubeMX2 output in cubemx/securecan_cmake is compiled from here and never edited. Its own
# CMake files are not used: they take whichever compiler is on PATH and build only one program.
cmake_minimum_required(VERSION 3.21)

if(NOT CMAKE_TOOLCHAIN_FILE)
  set(CMAKE_TOOLCHAIN_FILE ${CMAKE_CURRENT_LIST_DIR}/cmake/arm-none-eabi.cmake)
endif()
project(securecan C)

set(NODE_ROLE "A;B" CACHE STRING "Node roles to build: A;B, A or B")
if(NOT NODE_ROLE)
  message(FATAL_ERROR "NODE_ROLE is empty: use A;B, A or B.")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_EXECUTABLE_SUFFIX .elf)
add_compile_options(-Og -g3 -fstack-usage --specs=nano.specs)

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
foreach(driver "" _cortex _dma _fdcan _flash_itf _gpio _icache _pwr _q _rcc _uart)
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

# --- Our programs ---
# firmware_program(<name> <sources...>): links them with the board code and the shared modules.
function(firmware_program name)
  add_executable(${name}
    ${ARGN}
    app/board.c
    app/link_test.c
    app/port_can.c
    app/port_uart.c
    lib/can_link/can_link.c
    lib/telemetry/telemetry.c)
  set_target_properties(${name} PROPERTIES
    C_EXTENSIONS OFF
    LINK_DEPENDS ${CUBE_DEVICE}/stm32c562xe_flash.ld)
  target_include_directories(${name} PRIVATE app lib/can_link lib/telemetry)
  target_compile_options(${name} PRIVATE -Wall -Wextra -Werror)
  target_link_libraries(${name} PRIVATE cube)
  target_link_options(${name} PRIVATE
    -T${CUBE_DEVICE}/stm32c562xe_flash.ld
    -Wl,--gc-sections -Wl,-Map=${name}.map -Wl,--print-memory-usage
    -static --specs=nano.specs --specs=nosys.specs)
endfunction()

foreach(role IN LISTS NODE_ROLE)
  if(NOT role MATCHES "^[AB]$")
    message(FATAL_ERROR "NODE_ROLE must be A;B, A or B, not '${role}'.")
  endif()
  string(TOLOWER ${role} node)
  firmware_program(securecan_${node} app/main.c app/node_${node}.c)
endforeach()

# Bring-up: FDCAN internal loopback on one board.
firmware_program(can_loopback app/loopback_main.c)
