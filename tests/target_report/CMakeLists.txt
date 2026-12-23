# Compiles the ML-KEM sources for the STM32C562 to measure stack and code size.
# Nothing here runs on a board. Driven by tools/mlkem_report.py.
cmake_minimum_required(VERSION 3.22)
project(mlkem_target_report C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

include(${CMAKE_CURRENT_SOURCE_DIR}/../../firmware/lib/mlkem/mlkem.cmake)

# Link only what the given entry points reach, so that `size` gives their real flash cost.
# randombytes() is the application's hook: it is resolved to address 0 and not counted.
function(add_probe name library)
  file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/empty.c "typedef int not_empty;\n")
  add_executable(${name} ${CMAKE_CURRENT_BINARY_DIR}/empty.c)
  target_link_libraries(${name} PRIVATE ${library})
  target_link_options(${name} PRIVATE
    -nostartfiles --specs=nano.specs -Wl,--gc-sections -Wl,--defsym=randombytes=0
    -Wl,-Ttext=0x08000000 -Wl,-e,0)
  foreach(entry ${ARGN})
    target_link_options(${name} PRIVATE -Wl,-u,${entry})
  endforeach()
endfunction()

foreach(opt Os O2 O3)
  mlkem_add_library(mlkem_${opt} -${opt} -fstack-usage -fcallgraph-info=su)
  add_probe(probe_${opt}_encaps mlkem_${opt} mlkem_encaps)
  add_probe(probe_${opt}_decaps mlkem_${opt} mlkem_decaps)
  add_probe(probe_${opt}_both mlkem_${opt} mlkem_encaps mlkem_decaps)
endforeach()
