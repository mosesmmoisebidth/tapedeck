# tapedeck studio: the desktop debugger.
# Dear ImGui (docking) on SDL2 + OpenGL 3, Zydis for disassembly, elfutils
# libdw for DWARF debug info.
include(FetchContent)

FetchContent_Declare(imgui
  GIT_REPOSITORY https://github.com/ocornut/imgui.git
  GIT_TAG v1.93.1-docking
  GIT_SHALLOW TRUE)
FetchContent_Declare(zydis
  GIT_REPOSITORY https://github.com/zyantific/zydis.git
  GIT_TAG v4.1.1
  GIT_SHALLOW TRUE
  GIT_SUBMODULES dependencies/zycore)

set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_MAN OFF CACHE BOOL "" FORCE)
set(ZYDIS_FEATURE_ENCODER OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(imgui zydis)

add_library(imgui STATIC
  ${imgui_SOURCE_DIR}/imgui.cpp
  ${imgui_SOURCE_DIR}/imgui_draw.cpp
  ${imgui_SOURCE_DIR}/imgui_tables.cpp
  ${imgui_SOURCE_DIR}/imgui_widgets.cpp
  ${imgui_SOURCE_DIR}/backends/imgui_impl_sdl2.cpp
  ${imgui_SOURCE_DIR}/backends/imgui_impl_opengl3.cpp)
target_include_directories(imgui PUBLIC ${imgui_SOURCE_DIR} ${imgui_SOURCE_DIR}/backends)
target_link_libraries(imgui PUBLIC SDL2::SDL2 OpenGL::GL)

# Embed the fonts into the binary so the app looks the same everywhere.
set(TD_FONTS "Inter-Regular,Inter-SemiBold,JetBrainsMono-Regular")  # commas: a ; would split the command
set(TD_FONT_CPP ${CMAKE_CURRENT_BINARY_DIR}/fonts_embedded.cpp)
add_custom_command(
  OUTPUT ${TD_FONT_CPP}
  COMMAND ${CMAKE_COMMAND} -DOUT=${TD_FONT_CPP} -DDIR=${CMAKE_CURRENT_SOURCE_DIR}/fonts
          -DNAMES=${TD_FONTS} -P ${CMAKE_CURRENT_SOURCE_DIR}/embed_fonts.cmake
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/embed_fonts.cmake
          ${CMAKE_CURRENT_SOURCE_DIR}/fonts/Inter-Regular.ttf
          ${CMAKE_CURRENT_SOURCE_DIR}/fonts/Inter-SemiBold.ttf
          ${CMAKE_CURRENT_SOURCE_DIR}/fonts/JetBrainsMono-Regular.ttf
  COMMENT "Embedding fonts")

add_executable(tapedeck-studio
  main.cpp
  app.cpp
  debuginfo.cpp
  disasm.cpp
  engine.cpp
  theme.cpp
  ${TD_FONT_CPP})
target_include_directories(tapedeck-studio PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${LIBDW_INCLUDE_DIRS})
target_link_libraries(tapedeck-studio PRIVATE tapedeck_core imgui Zydis ${LIBDW_LIBRARIES} z pthread)
target_compile_options(tapedeck-studio PRIVATE -Wall -Wextra)
install(TARGETS tapedeck-studio RUNTIME DESTINATION bin COMPONENT tapedeck)
