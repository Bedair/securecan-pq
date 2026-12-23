# CMake toolchain file: STM32C562RE (Cortex-M33, single-precision FPU, DSP extension).
# Set ARM_TOOLCHAIN_BIN to the compiler's bin directory if it is not on PATH.
set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_PROCESSOR arm)

set(ARM_TOOLCHAIN_BIN "" CACHE PATH "Directory containing arm-none-eabi-gcc")
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES ARM_TOOLCHAIN_BIN)
find_program(ARM_GCC arm-none-eabi-gcc HINTS ${ARM_TOOLCHAIN_BIN} REQUIRED)
set(CMAKE_C_COMPILER ${ARM_GCC})
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

set(CMAKE_C_FLAGS_INIT
  "-mcpu=cortex-m33 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -ffunction-sections -fdata-sections")
