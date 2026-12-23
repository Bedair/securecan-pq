# Compare the SHA-256 of the KAT program's output with the ML-KEM-768 value in META.yml.
# The output is piped straight into sha256sum: it is neither shown nor stored.
file(READ ${META} meta)
string(REGEX MATCH "name: ML-KEM-768.*name: ML-KEM-1024" section "${meta}")
string(REGEX MATCH "kat-sha256: ([0-9a-f]+)" unused "${section}")
set(expected "${CMAKE_MATCH_1}")
string(LENGTH "${expected}" expected_length)
if(NOT expected_length EQUAL 64)
  message(FATAL_ERROR "No ML-KEM-768 kat-sha256 found in ${META}")
endif()

execute_process(
  COMMAND ${GEN_KAT}
  COMMAND sha256sum
  OUTPUT_VARIABLE actual
  RESULTS_VARIABLE results)
if(NOT results STREQUAL "0;0")
  message(FATAL_ERROR "KAT program failed: ${results}")
endif()
string(SUBSTRING "${actual}" 0 64 actual)

if(NOT actual STREQUAL expected)
  message(FATAL_ERROR "KAT hash mismatch\n  expected ${expected}\n  actual   ${actual}")
endif()
message(STATUS "ML-KEM-768 KAT hash matches META.yml: ${expected}")
