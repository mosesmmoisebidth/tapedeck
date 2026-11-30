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
  src/bench.cpp
  src/dump.cpp
  src/envcheck.cpp
  src/format.cpp
  src/launch.cpp
  src/perf_ticks.cpp
  src/recorder.cpp
  src/replayer.cpp
  src/syscall_model.cpp
  src/syscalls.cpp
  src/trace.cpp
  src/tracee.cpp
  src/util.cpp
  asm/calibrate.S
  asm/vdso_stubs.S)
target_include_directories(tapedeck PRIVATE src)
target_compile_definitions(tapedeck PRIVATE TAPEDECK_VERSION="${PROJECT_VERSION}")
target_compile_options(tapedeck PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wshadow>)

# Small programs the tests record.
enable_testing()
foreach(prog hello rdtsc files loop random clock pid crash alarm)
  add_executable(td_test_${prog} tests/programs/${prog}.c)
  set_target_properties(td_test_${prog} PROPERTIES
    OUTPUT_NAME ${prog}
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
endforeach()
add_test(NAME smoke COMMAND bash ${CMAKE_SOURCE_DIR}/tests/smoke.sh ${CMAKE_BINARY_DIR})
