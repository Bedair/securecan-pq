# ML-KEM sources and build settings, shared by the host tests and every target build.
#
#   mlkem_add_library(<name> [XKCP] [extra compile options...])
#
# XKCP replaces Keccak with XKCP's ARMv7-M assembly (lib/mlkem/m33). The rest is portable C, and without it all is.

set(MLKEM_LIB_DIR ${CMAKE_CURRENT_LIST_DIR})
get_filename_component(MLKEM_NATIVE_ROOT
  ${CMAKE_CURRENT_LIST_DIR}/../../third_party/mlkem-native ABSOLUTE)
get_filename_component(XKCP_ROOT ${CMAKE_CURRENT_LIST_DIR}/../../third_party/xkcp ABSOLUTE)

function(mlkem_add_library name)
  set(options ${ARGN})
  list(REMOVE_ITEM options XKCP)
  # mlkem_native.c is the library's monolithic build: one file that includes all the others.
  add_library(${name} STATIC
    ${MLKEM_LIB_DIR}/mlkem.c
    ${MLKEM_NATIVE_ROOT}/mlkem/mlkem_native.c)
  target_include_directories(${name}
    PUBLIC ${MLKEM_LIB_DIR}
    PRIVATE ${MLKEM_NATIVE_ROOT}/mlkem ${MLKEM_LIB_DIR}/../secmem)
  target_compile_definitions(${name} PRIVATE MLK_CONFIG_FILE="mlkem_config.h")
  target_compile_options(${name} PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall> $<$<COMPILE_LANGUAGE:C>:-Wextra> -Werror
    ${options})
  if("XKCP" IN_LIST ARGN)
    target_sources(${name} PRIVATE ${XKCP_ROOT}/KeccakP-1600-inplace-32bi-armv7m-le-gcc.s)
    target_compile_definitions(${name} PRIVATE MLKEM_XKCP)
  endif()
endfunction()
