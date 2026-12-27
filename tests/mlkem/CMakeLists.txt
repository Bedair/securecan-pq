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

# 3. The ML-KEM-768 cases of NIST ACVP and Wycheproof. tools/mlkem_test.py sends the same ones to a board.
add_executable(test_mlkem_vectors test_mlkem_vectors.c test_only_rng.c ${FIRMWARE_DIR}/app/mlkem_check.c)
target_link_libraries(test_mlkem_vectors PRIVATE mlkem)
target_include_directories(test_mlkem_vectors PRIVATE ${FIRMWARE_DIR}/app ${MLKEM_NATIVE_ROOT}/mlkem
  ${MLKEM_NATIVE_ROOT}/test)
target_compile_definitions(test_mlkem_vectors PRIVATE MLK_CONFIG_FILE="mlkem_config.h")
target_compile_options(test_mlkem_vectors PRIVATE -Wall -Wextra -Werror)
add_test(NAME mlkem_acvp_wycheproof
  COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/../../tools/mlkem_vectors.py $<TARGET_FILE:test_mlkem_vectors>)
set_tests_properties(mlkem_acvp_wycheproof PROPERTIES TIMEOUT 120 ENVIRONMENT PYTHONDONTWRITEBYTECODE=1)
