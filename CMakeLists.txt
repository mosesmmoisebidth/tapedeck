cmake_minimum_required(VERSION 3.20)
project(tapedeck
  VERSION 0.0.1
  DESCRIPTION "Time-travel debugger for x86-64 Linux"
  LANGUAGES C CXX ASM)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  message(FATAL_ERROR "tapedeck runs on x86-64 Linux only")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

add_executable(tapedeck
  src/main.cpp
  src/envcheck.cpp
  src/perf_ticks.cpp
  src/util.cpp
  asm/calibrate.S)
target_include_directories(tapedeck PRIVATE src)
target_compile_definitions(tapedeck PRIVATE TAPEDECK_VERSION="${PROJECT_VERSION}")
target_compile_options(tapedeck PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wshadow>)
