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

add_subdirectory(mlkem)
