# tapedeck for Windows: the launcher that runs tapedeck inside WSL 2.
# A separate project, because tapedeck itself builds on Linux only.
#
#   cmake -S windows -B build-win && cmake --build build-win --config Release
#
# (or with MinGW: x86_64-w64-mingw32-g++ -O2 -std=c++17 -municode -static -s
#  -DTAPEDECK_VERSION_NUMBER=0.4.0 windows/tapedeck_win.cpp -o tapedeck.exe)
cmake_minimum_required(VERSION 3.20)
project(tapedeck_windows LANGUAGES CXX)

if(NOT WIN32)
  message(FATAL_ERROR "This is the Windows launcher; build tapedeck itself from the top-level CMakeLists.txt on Linux")
endif()

file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/../CMakeLists.txt version_line REGEX "^  VERSION [0-9.]+$")
string(REGEX REPLACE "^  VERSION ([0-9.]+)$" "\\1" TAPEDECK_VERSION "${version_line}")

add_executable(tapedeck tapedeck_win.cpp)
set_target_properties(tapedeck PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
target_compile_definitions(tapedeck PRIVATE UNICODE _UNICODE TAPEDECK_VERSION_NUMBER=${TAPEDECK_VERSION})
if(MSVC)
  target_compile_options(tapedeck PRIVATE /W4 /utf-8)
  set_property(TARGET tapedeck PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")  # no runtime DLLs needed
else()
  target_compile_options(tapedeck PRIVATE -Wall -Wextra -municode)
  target_link_options(tapedeck PRIVATE -municode -static -s)
endif()
