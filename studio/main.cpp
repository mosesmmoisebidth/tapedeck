// tapedeck studio: entry point. SDL2 window, OpenGL 3 context, Dear ImGui.
#include <SDL.h>
#include <SDL_opengl.h>
#include <imgui.h>
#include <imgui_impl_opengl3.h>
#include <imgui_impl_sdl2.h>
#include <zlib.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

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

namespace {

// A minimal PNG writer for screenshots (zlib for the image data).
uint32_t crc32_of(const unsigned char* p, size_t n, uint32_t crc = 0xffffffffu) {
  static uint32_t table[256];
  static bool ready = false;
  if (!ready) {
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xedb88320u ^ (c >> 1) : c >> 1;
      table[i] = c;
    }
    ready = true;
  }
  for (size_t i = 0; i < n; ++i) crc = table[(crc ^ p[i]) & 0xff] ^ (crc >> 8);
  return crc;
}

bool write_png(const std::string& path, int w, int h, const std::vector<unsigned char>& rgba) {
  std::vector<unsigned char> raw;
  raw.reserve(static_cast<size_t>(h) * (static_cast<size_t>(w) * 4 + 1));
  for (int y = 0; y < h; ++y) {
    raw.push_back(0);
    const unsigned char* row = rgba.data() + static_cast<size_t>(y) * static_cast<size_t>(w) * 4;
    raw.insert(raw.end(), row, row + static_cast<size_t>(w) * 4);
  }
  uLongf zlen = compressBound(static_cast<uLong>(raw.size()));
  std::vector<unsigned char> z(zlen);
  if (compress2(z.data(), &zlen, raw.data(), static_cast<uLong>(raw.size()), Z_BEST_COMPRESSION) != Z_OK) return false;
  z.resize(zlen);

  FILE* f = fopen(path.c_str(), "wb");
  if (!f) return false;
  auto be32 = [&](uint32_t v) {
    unsigned char q[4] = {static_cast<unsigned char>(v >> 24), static_cast<unsigned char>(v >> 16),
                          static_cast<unsigned char>(v >> 8), static_cast<unsigned char>(v)};
    fwrite(q, 1, 4, f);
  };
  auto chunk = [&](const char* type, const std::vector<unsigned char>& data) {
    be32(static_cast<uint32_t>(data.size()));
    std::vector<unsigned char> td(type, type + 4);
    td.insert(td.end(), data.begin(), data.end());
    fwrite(td.data(), 1, td.size(), f);
    be32(crc32_of(td.data(), td.size()) ^ 0xffffffffu);
  };
  static const unsigned char sig[8] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'};
  fwrite(sig, 1, 8, f);
  std::vector<unsigned char> ihdr = {static_cast<unsigned char>(w >> 24), static_cast<unsigned char>(w >> 16),
                                     static_cast<unsigned char>(w >> 8),  static_cast<unsigned char>(w),
                                     static_cast<unsigned char>(h >> 24), static_cast<unsigned char>(h >> 16),
                                     static_cast<unsigned char>(h >> 8),  static_cast<unsigned char>(h),
                                     8, 6, 0, 0, 0};
  chunk("IHDR", ihdr);
  chunk("IDAT", z);
  chunk("IEND", {});
  fclose(f);
  return true;
}

std::vector<std::string> split(const std::string& s, char sep) {
  std::vector<std::string> out;
  size_t start = 0;
  while (start <= s.size()) {
    size_t end = s.find(sep, start);
    if (end == std::string::npos) end = s.size();
    if (end > start) out.push_back(s.substr(start, end - start));
    start = end + 1;
  }
  return out;
}

}  // namespace

int main(int argc, char** argv) {
  std::string trace = td::default_trace_root() + "/latest";
  std::string screenshot, script;
  int win_w = 1680, win_h = 1000;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "-h" || a == "--help") {
      printf("usage: tapedeck-studio [--run CMD,CMD,...] [--screenshot OUT.png] [--size WxH] [TRACE_DIR]\n"
             "  TRACE_DIR defaults to the latest recording.\n"
             "  --run commands: bp=FUNCTION cont rcont step rstep next prev end restart event=N who=VAR frame=N\n");
      return 0;
    }
    if (a == "--screenshot" && i + 1 < argc) {
      screenshot = argv[++i];
    } else if (a == "--run" && i + 1 < argc) {
      script = argv[++i];
    } else if (a == "--size" && i + 1 < argc) {
      sscanf(argv[++i], "%dx%d", &win_w, &win_h);
    } else {
      trace = a;
    }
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
  SDL_Window* window = SDL_CreateWindow("tapedeck studio", SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, win_w, win_h,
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
  if (!script.empty() || !screenshot.empty()) app.set_script(split(script, ','));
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
    if (!screenshot.empty() && app.script_done()) {
      std::vector<unsigned char> px(static_cast<size_t>(w) * static_cast<size_t>(h) * 4);
      glPixelStorei(GL_PACK_ALIGNMENT, 1);
      glReadPixels(0, 0, w, h, GL_RGBA, GL_UNSIGNED_BYTE, px.data());
      std::vector<unsigned char> flipped(px.size());
      size_t stride = static_cast<size_t>(w) * 4;
      for (int y = 0; y < h; ++y) {
        memcpy(flipped.data() + static_cast<size_t>(y) * stride, px.data() + static_cast<size_t>(h - 1 - y) * stride, stride);
      }
      bool ok = write_png(screenshot, w, h, flipped);
      fprintf(stderr, ok ? "tapedeck studio: wrote %s (%dx%d)\n" : "tapedeck studio: cannot write %s\n",
              screenshot.c_str(), w, h);
      running = false;
    } else if (screenshot.empty() && app.script_done()) {
      // A script without a screenshot just keeps the window open.
    }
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
