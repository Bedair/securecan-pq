include(${FIRMWARE_DIR}/lib/mlkem/mlkem.cmake)

# 1. The wrapper and library exactly as configured for the firmware, against the library's vectors.
mlkem_add_library(mlkem)
add_executable(test_mlkem test_mlkem.c test_only_rng.c)
target_link_libraries(test_mlkem PRIVATE mlkem)
target_include_directories(test_mlkem PRIVATE ${MLKEM_NATIVE_ROOT}/test)
target_compile_options(test_mlkem PRIVATE -Wall -Wextra -Werror)
add_test(NAME mlkem_vectors COMMAND test_mlkem)

# 2. The library's own 100-iteration KAT program, unmodified, checked against the hash in META.yml.
mlkem_add_library(mlkem_kat_lib)
target_compile_definitions(mlkem_kat_lib PRIVATE MLKEM_KAT_BUILD)
add_executable(mlkem_gen_kat ${MLKEM_NATIVE_ROOT}/test/src/gen_KAT.c test_only_rng.c)
target_link_libraries(mlkem_gen_kat PRIVATE mlkem_kat_lib)
target_include_directories(mlkem_gen_kat PRIVATE ${MLKEM_NATIVE_ROOT}/test)
target_compile_definitions(mlkem_gen_kat PRIVATE MLKEM_KAT_BUILD MLK_CONFIG_FILE="mlkem_config.h")
add_test(NAME mlkem_kat_hash
  COMMAND ${CMAKE_COMMAND}
    -DGEN_KAT=$<TARGET_FILE:mlkem_gen_kat>
    -DMETA=${MLKEM_NATIVE_ROOT}/META.yml
    -P ${CMAKE_CURRENT_SOURCE_DIR}/check_kat_hash.cmake)
