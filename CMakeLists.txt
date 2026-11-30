cmake_minimum_required(VERSION 3.20)
project(tapedeck
  VERSION 0.4.0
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

# Everything except the command line front end, shared by the CLI, the tests
# and tapedeck studio.
add_library(tapedeck_core STATIC
  src/bench.cpp
  src/dump.cpp
  src/envcheck.cpp
  src/export.cpp
  src/format.cpp
  src/gdb_cmds.cpp
  src/gdbserver.cpp
  src/launch.cpp
  src/perf_ticks.cpp
  src/recorder.cpp
  src/replayer.cpp
  src/script_cmd.cpp
  src/session.cpp
  src/syscall_model.cpp
  src/syscalls.cpp
  src/trace.cpp
  src/tracee.cpp
  src/util.cpp
  asm/calibrate.S
  asm/vdso_stubs.S)
target_include_directories(tapedeck_core PUBLIC src)
target_compile_options(tapedeck_core PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wshadow>)

add_executable(tapedeck src/main.cpp)
target_link_libraries(tapedeck PRIVATE tapedeck_core)
target_compile_definitions(tapedeck PRIVATE TAPEDECK_VERSION="${PROJECT_VERSION}")
target_compile_options(tapedeck PRIVATE -Wall -Wextra -Wshadow)

# Loaded into recorded programs: records common system calls in process
# (Phase 8). tapedeck looks for it next to its own binary.
add_library(tapedeck_preload SHARED preload/preload.c preload/gadget.S)
set_target_properties(tapedeck_preload PROPERTIES
  OUTPUT_NAME tapedeck_preload
  LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}
  C_VISIBILITY_PRESET default)
# No SSE/AVX registers in its code: td_hook runs in the middle of libc
# functions that may keep vector values live across a system call.
target_compile_options(tapedeck_preload PRIVATE $<$<COMPILE_LANGUAGE:C>:-O2 -Wall -Wextra -fno-builtin -mgeneral-regs-only>)
target_link_options(tapedeck_preload PRIVATE -Wl,-z,now)
add_dependencies(tapedeck tapedeck_preload)

# Small programs the tests record.
enable_testing()
foreach(prog hello rdtsc files loop random clock pid crash alarm watch spawn childsig)
  add_executable(td_test_${prog} tests/programs/${prog}.c)
  set_target_properties(td_test_${prog} PROPERTIES
    OUTPUT_NAME ${prog}
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
  target_compile_options(td_test_${prog} PRIVATE -g)  # they are debugging targets, in every build type
endforeach()
# The time-travel test wants plain, unoptimised code with debug info.
target_compile_options(td_test_watch PRIVATE -O0 -g)
# Multithreaded test programs (Phase 7).
find_package(Threads REQUIRED)
foreach(prog race pingpong bufstress)
  add_executable(td_test_${prog} tests/programs/${prog}.c)
  set_target_properties(td_test_${prog} PROPERTIES
    OUTPUT_NAME ${prog}
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
  target_compile_options(td_test_${prog} PRIVATE -g)
  target_link_libraries(td_test_${prog} PRIVATE Threads::Threads)
endforeach()

# The demo: a toy market maker with a bug (see examples/strategy).
add_executable(market_maker examples/strategy/market_maker.c)
target_compile_options(market_maker PRIVATE -O0 -g)
set_target_properties(market_maker PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/examples)

add_executable(td_session_test tests/session_test.cpp)
target_link_libraries(td_session_test PRIVATE tapedeck_core)
set_target_properties(td_session_test PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)

add_test(NAME smoke COMMAND bash ${CMAKE_SOURCE_DIR}/tests/smoke.sh ${CMAKE_BINARY_DIR})

# Installed layout: bin/tapedeck (and bin/tapedeck-studio), lib/tapedeck/
# libtapedeck_preload.so (tapedeck looks for it at ../lib/tapedeck), docs under
# share/doc/tapedeck. All in the "tapedeck" component, so libraries fetched
# for the studio (Zydis) stay out:
#   cmake --install build --component tapedeck --prefix ~/.local
# `cpack -G DEB` packages the same files for Debian and Ubuntu.
install(TARGETS tapedeck RUNTIME DESTINATION bin COMPONENT tapedeck)
install(TARGETS tapedeck_preload LIBRARY DESTINATION lib/tapedeck COMPONENT tapedeck)
install(FILES README.md LICENSE docs/PLAN.md docs/DESIGN.md DESTINATION share/doc/tapedeck COMPONENT tapedeck)
install(FILES examples/strategy/market_maker.c examples/strategy/tape.csv examples/strategy/README.md
        DESTINATION share/doc/tapedeck/examples/strategy COMPONENT tapedeck)
install(FILES studio/fonts/Inter-OFL.txt studio/fonts/JetBrainsMono-OFL.txt
        DESTINATION share/doc/tapedeck/licenses COMPONENT tapedeck)
set(CPACK_INSTALL_CMAKE_PROJECTS "${CMAKE_BINARY_DIR};tapedeck;tapedeck;/")  # build dir; name; component; dir

set(CPACK_PACKAGE_NAME tapedeck)
set(CPACK_PACKAGE_VENDOR "mosesmmoisebidth")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Time-travel debugger for x86-64 Linux: record, replay exactly, run backwards")
set(CPACK_PACKAGE_CONTACT "mosesmmoisebidth <119643253+mosesmmoisebidth@users.noreply.github.com>")
set(CPACK_PACKAGING_INSTALL_PREFIX /usr)
set(CPACK_STRIP_FILES ON)
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_ARCHITECTURE amd64)
set(CPACK_DEBIAN_PACKAGE_SECTION devel)
set(CPACK_DEBIAN_PACKAGE_HOMEPAGE "https://github.com/mosesmmoisebidth/tapedeck")
set(CPACK_DEBIAN_PACKAGE_DEPENDS "libc6 (>= 2.35)")
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "libsdl2-2.0-0, libdw1, libgl1")  # for tapedeck studio
include(CPack)

# tapedeck studio, the desktop UI. Needs SDL2, OpenGL and elfutils libdw.
option(TAPEDECK_STUDIO "Build tapedeck studio, the desktop debugger" ON)
if(TAPEDECK_STUDIO)
  find_package(SDL2 QUIET)
  find_package(OpenGL QUIET)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(LIBDW QUIET libdw)
  endif()
  if(SDL2_FOUND AND OpenGL_FOUND AND LIBDW_FOUND)
    add_subdirectory(studio)
  else()
    message(STATUS "tapedeck studio skipped: it needs SDL2, OpenGL and libdw (elfutils)")
  endif()
endif()
