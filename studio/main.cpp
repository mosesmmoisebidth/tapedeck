// tapedeck studio: entry point. SDL2 window, OpenGL 3 context, Dear ImGui.
#include <SDL.h>
#include <SDL_opengl.h>
#include <imgui.h>
#include <imgui_impl_opengl3.h>
#include <imgui_impl_sdl2.h>

#include <cstdio>
#include <string>

#include "app.hpp"
#include "engine.hpp"
#include "palette.hpp"
#include "recorder.hpp"

extern const unsigned char td_font_Inter_Regular[];
extern const std::size_t td_font_Inter_Regular_size;
extern const unsigned char td_font_Inter_SemiBold[];
extern const std::size_t td_font_Inter_SemiBold_size;
extern const unsigned char td_font_JetBrainsMono_Regular[];
extern const std::size_t td_font_JetBrainsMono_Regular_size;

int main(int argc, char** argv) {
  std::string trace = argc > 1 ? argv[1] : td::default_trace_root() + "/latest";
  if (trace == "-h" || trace == "--help") {
    printf("usage: tapedeck-studio [TRACE_DIR]   (default: the latest recording)\n");
    return 0;
  }

  if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_TIMER) != 0) {
    fprintf(stderr, "tapedeck studio: cannot start SDL: %s\n", SDL_GetError());
    return 1;
  }
  SDL_GL_SetAttribute(SDL_GL_CONTEXT_FLAGS, 0);
  SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE);
  SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
  SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 3);
  SDL_GL_SetAttribute(SDL_GL_DOUBLEBUFFER, 1);
  SDL_GL_SetAttribute(SDL_GL_DEPTH_SIZE, 0);
  SDL_GL_SetAttribute(SDL_GL_STENCIL_SIZE, 8);
  SDL_Window* window = SDL_CreateWindow("tapedeck studio", SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, 1680, 1000,
                                        SDL_WINDOW_OPENGL | SDL_WINDOW_RESIZABLE | SDL_WINDOW_ALLOW_HIGHDPI);
  if (!window) {
    fprintf(stderr, "tapedeck studio: cannot open a window: %s\n", SDL_GetError());
    return 1;
  }
  SDL_GLContext gl = SDL_GL_CreateContext(window);
  if (!gl) {
    fprintf(stderr, "tapedeck studio: no OpenGL 3.3 context: %s\n", SDL_GetError());
    return 1;
  }
  SDL_GL_MakeCurrent(window, gl);
  SDL_GL_SetSwapInterval(1);

  IMGUI_CHECKVERSION();
  ImGui::CreateContext();
  ImGuiIO& io = ImGui::GetIO();
  io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard | ImGuiConfigFlags_DockingEnable;
  io.IniFilename = nullptr;  // the layout is built fresh every start

  ImFontConfig cfg;
  cfg.FontDataOwnedByAtlas = false;
  studio::Fonts fonts;
  fonts.ui = io.Fonts->AddFontFromMemoryTTF(const_cast<unsigned char*>(td_font_Inter_Regular),
                                            static_cast<int>(td_font_Inter_Regular_size), 16.0f, &cfg);
  fonts.bold = io.Fonts->AddFontFromMemoryTTF(const_cast<unsigned char*>(td_font_Inter_SemiBold),
                                              static_cast<int>(td_font_Inter_SemiBold_size), 16.0f, &cfg);
  fonts.mono = io.Fonts->AddFontFromMemoryTTF(const_cast<unsigned char*>(td_font_JetBrainsMono_Regular),
                                              static_cast<int>(td_font_JetBrainsMono_Regular_size), 15.0f, &cfg);
  io.FontDefault = fonts.ui;
  ImGui::GetStyle().FontSizeBase = 16.0f;
  studio::apply_theme();

  ImGui_ImplSDL2_InitForOpenGL(window, gl);
  ImGui_ImplOpenGL3_Init("#version 330 core");

  studio::Engine engine;
  engine.start(trace);
  studio::App app(engine, fonts);
  std::string title;

  bool running = true;
  int idle_frames = 0;
  while (running) {
    // Sleep until something happens, unless something is moving on screen.
    SDL_Event e;
    bool got = app.animating() || idle_frames < 3 ? SDL_WaitEventTimeout(&e, 16) : SDL_WaitEventTimeout(&e, 250);
    idle_frames = got ? 0 : idle_frames + 1;
    while (got) {
      ImGui_ImplSDL2_ProcessEvent(&e);
      if (e.type == SDL_QUIT) running = false;
      if (e.type == SDL_WINDOWEVENT && e.window.event == SDL_WINDOWEVENT_CLOSE &&
          e.window.windowID == SDL_GetWindowID(window)) {
        running = false;
      }
      got = SDL_PollEvent(&e);
    }
    ImGui_ImplOpenGL3_NewFrame();
    ImGui_ImplSDL2_NewFrame();
    ImGui::NewFrame();
    app.frame();
    ImGui::Render();
    if (app.title() != title) {
      title = app.title();
      SDL_SetWindowTitle(window, title.c_str());
    }
    int w = 0, h = 0;
    SDL_GL_GetDrawableSize(window, &w, &h);
    glViewport(0, 0, w, h);
    ImVec4 bg = studio::pal::v4(studio::pal::kBg);
    glClearColor(bg.x, bg.y, bg.z, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
    SDL_GL_SwapWindow(window);
  }

  ImGui_ImplOpenGL3_Shutdown();
  ImGui_ImplSDL2_Shutdown();
  ImGui::DestroyContext();
  SDL_GL_DeleteContext(gl);
  SDL_DestroyWindow(window);
  SDL_Quit();
  return 0;
}
