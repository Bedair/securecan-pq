# CMake toolchain file: STM32C562RE (Cortex-M33, single-precision FPU, DSP extension).
#
# The compiler is pinned to the GCC 14.3.1 that comes with STM32CubeIDE ("GNU Tools for STM32").
# PATH is never searched, and any other version stops the configure step. If STM32CubeIDE is not
# under C:/ST, pass its compiler's directory with -DARM_TOOLCHAIN_BIN=<dir>.
set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_PROCESSOR arm)

set(ARM_GCC_REQUIRED_VERSION 14.3.1)
set(ARM_TOOLCHAIN_BIN "" CACHE PATH "Directory containing arm-none-eabi-gcc ${ARM_GCC_REQUIRED_VERSION}")
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES ARM_TOOLCHAIN_BIN)

if(ARM_TOOLCHAIN_BIN)
  set(arm_gcc_dirs ${ARM_TOOLCHAIN_BIN})
else()
  file(GLOB arm_gcc_dirs
    "C:/ST/STM32CubeIDE_*/STM32CubeIDE/plugins/*gnu-tools-for-stm32.14.3.rel1.*/tools/bin")
endif()

unset(ARM_GCC CACHE)
find_program(ARM_GCC arm-none-eabi-gcc PATHS ${arm_gcc_dirs} NO_DEFAULT_PATH)
if(NOT ARM_GCC)
  message(FATAL_ERROR "arm-none-eabi-gcc ${ARM_GCC_REQUIRED_VERSION} not found in STM32CubeIDE under "
    "C:/ST. Pass -DARM_TOOLCHAIN_BIN=<its bin directory>. PATH is deliberately not searched.")
endif()
execute_process(COMMAND ${ARM_GCC} -dumpfullversion
  OUTPUT_VARIABLE arm_gcc_version OUTPUT_STRIP_TRAILING_WHITESPACE)
if(NOT arm_gcc_version STREQUAL ARM_GCC_REQUIRED_VERSION)
  message(FATAL_ERROR "Wrong compiler: ${ARM_GCC} is GCC ${arm_gcc_version}, "
    "but this project requires ${ARM_GCC_REQUIRED_VERSION}.")
endif()

set(CMAKE_C_COMPILER ${ARM_GCC})
set(CMAKE_ASM_COMPILER ${ARM_GCC})
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

set(core_flags "-mcpu=cortex-m33 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard")
set(CMAKE_C_FLAGS_INIT "${core_flags} -ffunction-sections -fdata-sections")
set(CMAKE_ASM_FLAGS_INIT "${core_flags}")
