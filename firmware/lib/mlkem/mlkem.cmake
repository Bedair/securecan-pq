# ML-KEM sources and build settings, shared by the host tests and every target build.
#
#   mlkem_add_library(<name> [extra compile options...])

set(MLKEM_LIB_DIR ${CMAKE_CURRENT_LIST_DIR})
get_filename_component(MLKEM_NATIVE_ROOT
  ${CMAKE_CURRENT_LIST_DIR}/../../third_party/mlkem-native ABSOLUTE)

function(mlkem_add_library name)
  # mlkem_native.c is the library's monolithic build: one file that includes all the others.
  add_library(${name} STATIC
    ${MLKEM_LIB_DIR}/mlkem.c
    ${MLKEM_NATIVE_ROOT}/mlkem/mlkem_native.c)
  target_include_directories(${name}
    PUBLIC ${MLKEM_LIB_DIR}
    PRIVATE ${MLKEM_NATIVE_ROOT}/mlkem)
  target_compile_definitions(${name} PRIVATE MLK_CONFIG_FILE="mlkem_config.h")
  target_compile_options(${name} PRIVATE -Wall -Wextra -Werror ${ARGN})
endfunction()
