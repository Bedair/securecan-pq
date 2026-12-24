# Host unit tests and known-answer tests. Run in WSL with tests/run.sh.
cmake_minimum_required(VERSION 3.22)
project(securecan_tests C)

if(CMAKE_CROSSCOMPILING)
  message(FATAL_ERROR "These are host tests; the target build is in tests/target_report")
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(SANITIZE "Build with address and undefined-behaviour sanitizers" OFF)
if(SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()

enable_testing()
get_filename_component(FIRMWARE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../firmware ABSOLUTE)

add_test(NAME third_party_unmodified
  COMMAND sha256sum --check --strict --quiet mlkem-native.sha256
  WORKING_DIRECTORY ${FIRMWARE_DIR}/third_party)

include(${FIRMWARE_DIR}/lib/mlkem/mlkem.cmake)
add_subdirectory(mlkem)

# Portable modules, each tested against a fake of the hardware it needs.
function(add_unit_test name)
  add_executable(${name} ${ARGN})
  target_include_directories(${name} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${FIRMWARE_DIR}/app
    ${CMAKE_CURRENT_SOURCE_DIR}/cmac
    ${CMAKE_CURRENT_SOURCE_DIR}/common
    ${CMAKE_CURRENT_SOURCE_DIR}/kdf
    ${CMAKE_CURRENT_SOURCE_DIR}/mlkem
    ${CMAKE_CURRENT_SOURCE_DIR}/vectors
    ${FIRMWARE_DIR}/lib/can_link
    ${FIRMWARE_DIR}/lib/cli
    ${FIRMWARE_DIR}/lib/cmac
    ${FIRMWARE_DIR}/lib/cmac_hw
    ${FIRMWARE_DIR}/lib/cmac_sw
    ${FIRMWARE_DIR}/lib/freshness
    ${FIRMWARE_DIR}/lib/handshake
    ${FIRMWARE_DIR}/lib/isotp
    ${FIRMWARE_DIR}/lib/kdf
    ${FIRMWARE_DIR}/lib/metrics
    ${FIRMWARE_DIR}/lib/mlkem
    ${FIRMWARE_DIR}/lib/nvm
    ${FIRMWARE_DIR}/lib/secmem
    ${FIRMWARE_DIR}/lib/secoc
    ${FIRMWARE_DIR}/lib/telemetry
    ${FIRMWARE_DIR}/lib/trng)
  target_compile_options(${name} PRIVATE -Wall -Wextra -Werror)
  add_test(NAME ${name} COMMAND ${name})
endfunction()

add_unit_test(test_can_link can_link/test_can_link.c ${FIRMWARE_DIR}/lib/can_link/can_link.c)
add_unit_test(test_telemetry telemetry/test_telemetry.c ${FIRMWARE_DIR}/lib/telemetry/telemetry.c)
add_unit_test(test_link_test link_test/test_link_test.c ${FIRMWARE_DIR}/app/link_test.c)
add_unit_test(test_isotp isotp/test_isotp.c ${FIRMWARE_DIR}/lib/isotp/isotp.c)
add_unit_test(test_metrics metrics/test_metrics.c ${FIRMWARE_DIR}/lib/metrics/metrics.c)
add_unit_test(test_trng trng/test_trng.c ${FIRMWARE_DIR}/lib/trng/trng.c)

# The vector checks in common/ also run on the board (firmware/app/crypto_main.c).
set(CMAC_SOURCES
  ${FIRMWARE_DIR}/lib/cmac_hw/cmac_hw.c
  ${FIRMWARE_DIR}/lib/cmac_sw/aes256_sw.c
  ${FIRMWARE_DIR}/lib/cmac_sw/cmac_sw.c)
set(KDF_SOURCES ${FIRMWARE_DIR}/lib/kdf/kdf.c kdf/test_only_sha256.c)
add_unit_test(test_cmac cmac/test_cmac.c cmac/test_only_aes.c common/check_cmac.c ${CMAC_SOURCES})
add_unit_test(test_kdf kdf/test_kdf.c common/check_hash.c ${KDF_SOURCES})

add_unit_test(test_secoc secoc/test_secoc.c ${FIRMWARE_DIR}/lib/secoc/secoc.c
  ${FIRMWARE_DIR}/lib/freshness/freshness.c ${CMAC_SOURCES} cmac/test_only_aes.c)
add_unit_test(test_cli cli/test_cli.c ${FIRMWARE_DIR}/lib/cli/cli.c)
add_unit_test(test_nvm nvm/test_nvm.c ${FIRMWARE_DIR}/lib/nvm/nvm.c ${FIRMWARE_DIR}/lib/nvm/prov.c
  ${KDF_SOURCES})

# Both nodes in one process, with real ML-KEM. The test makes its own static keys, so it needs the
# library build that has key generation.
add_unit_test(test_handshake handshake/test_handshake.c ${FIRMWARE_DIR}/lib/handshake/handshake.c
  ${FIRMWARE_DIR}/lib/isotp/isotp.c ${CMAC_SOURCES} cmac/test_only_aes.c ${KDF_SOURCES}
  mlkem/test_only_rng.c)
target_link_libraries(test_handshake PRIVATE mlkem_kat_lib)
target_include_directories(test_handshake PRIVATE ${MLKEM_NATIVE_ROOT}/test ${MLKEM_NATIVE_ROOT}/mlkem)
target_compile_definitions(test_handshake PRIVATE MLKEM_KAT_BUILD MLK_CONFIG_FILE="mlkem_config.h")
