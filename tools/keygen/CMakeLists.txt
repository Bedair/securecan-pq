# Host tool that makes the nodes' static ML-KEM-768 and X25519 keys. Built and run by tools/provision.py.
cmake_minimum_required(VERSION 3.22)
project(securecan_keygen C)

set(CMAKE_BUILD_TYPE Release)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

include(${CMAKE_CURRENT_SOURCE_DIR}/../../firmware/lib/mlkem/mlkem.cmake)
mlkem_add_library(mlkem)

include(${CMAKE_CURRENT_SOURCE_DIR}/../../firmware/lib/x25519/x25519.cmake)
x25519_add_library(x25519)

add_executable(keygen keygen.c)
target_link_libraries(keygen PRIVATE mlkem x25519)
target_include_directories(keygen PRIVATE
  ${MLKEM_NATIVE_ROOT}/mlkem ${CMAKE_CURRENT_SOURCE_DIR}/../../firmware/lib/secmem)
target_compile_options(keygen PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(keygen PRIVATE MLK_CONFIG_FILE="mlkem_config.h")
