// tapedeck studio: the window and its panels.
#pragma once

#include <imgui.h>

#include <cstdint>
#include <string>
#include <vector>

#include "disasm.hpp"
#include "engine.hpp"

namespace studio {

struct Fonts {
  ImFont* ui = nullptr;
  ImFont* bold = nullptr;
  ImFont* mono = nullptr;
};

void apply_theme();

class App {
 public:
  App(Engine& engine, const Fonts& fonts);
  void frame();
  bool animating() const;  // keep redrawing (busy, or something just changed)
  std::string title() const;

 private:
  enum class Icon { kRestart, kReverseCont, kPrevLine, kReverseStep, kStep, kNextLine, kCont, kEnd };
  struct Token {
    int start;
    int len;
    ImU32 col;
  };

  void refresh();
  void shortcuts();
  void post(Cmd c, uint64_t a = 0, int64_t b = 0, const std::string& label = "");
  bool icon_button(const char* id, Icon icon, const char* tip, const char* key, bool enabled, bool accent = false);
  void toolbar();
  void status_bar();
  void dock_layout(ImGuiID dock);
  void timeline_window();
  void events_window();
  void source_window();
  void disasm_window();
  void registers_window();
  void variables_window();
  void stack_window();
  void memory_window();
  void output_window();
  void load_source(const std::string& file);

  Engine& eng_;
  Fonts fonts_;
  Snapshot snap_;
  uint64_t serial_ = UINT64_MAX;
  int frames_after_change_ = 0;
  bool layout_done_ = false;

  double tl_lo_ = 0;
  double tl_hi_ = 0;

  std::string src_file_;
  std::vector<std::string> src_lines_;
  std::vector<std::vector<Token>> src_tokens_;
  std::vector<uint64_t> src_line_addr_;  // per line (1-based index), 0 if no code
  bool scroll_source_ = false;
  bool scroll_disasm_ = false;
  bool scroll_events_ = false;
  std::vector<Insn> insns_;
  char mem_input_[32] = "";
};

}  // namespace studio
