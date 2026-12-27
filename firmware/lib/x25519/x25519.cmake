# X25519 sources and build settings, shared by the host tests, the key generator and the firmware.
#
#   x25519_add_library(<name>)
#
# The program that links it must supply randombytes(), as for ML-KEM.

set(X25519_LIB_DIR ${CMAKE_CURRENT_LIST_DIR})
get_filename_component(MONOCYPHER_ROOT
  ${CMAKE_CURRENT_LIST_DIR}/../../third_party/monocypher ABSOLUTE)

function(x25519_add_library name)
  add_library(${name} STATIC ${X25519_LIB_DIR}/x25519.c ${MONOCYPHER_ROOT}/src/monocypher.c)
  target_include_directories(${name}
    PUBLIC ${X25519_LIB_DIR}
    PRIVATE ${MONOCYPHER_ROOT}/src ${X25519_LIB_DIR}/../secmem ${X25519_LIB_DIR}/../trng)
  # One section per function: only X25519 of the whole library ends up in the program.
  target_compile_options(${name} PRIVATE -Wall -Wextra -Werror -ffunction-sections -fdata-sections)
endfunction()
