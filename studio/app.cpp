#include "app.hpp"

#include <imgui_internal.h>
#include <sys/syscall.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <set>
#include <sstream>

#include "format.hpp"
#include "palette.hpp"
#include "syscall_model.hpp"
#include "util.hpp"

namespace studio {
namespace {

using td::Event;
using td::EventKind;

enum class EvCat { kCall, kShaping, kOutput, kClock, kSignal, kProcess, kThread };

EvCat category(const Event& e) {
  switch (e.kind) {
    case EventKind::kRdtsc: return EvCat::kClock;
    case EventKind::kSignal: return EvCat::kSignal;
    case EventKind::kSwitch:
    case EventKind::kThreadStart: return EvCat::kThread;
    case EventKind::kSyscall:
      if ((e.nr == SYS_write || e.nr == SYS_writev) && (e.args[0] == 1 || e.args[0] == 2)) return EvCat::kOutput;
      if (td::replay_mode(e.nr) != td::ReplayMode::kEmulate) return EvCat::kShaping;
      return EvCat::kCall;
    default:
      return EvCat::kProcess;
  }
}

ImU32 cat_color(EvCat c) {
  switch (c) {
    case EvCat::kCall: return pal::kBlue;
    case EvCat::kShaping: return pal::kPurple;
    case EvCat::kOutput: return pal::kGreen;
    case EvCat::kClock: return pal::kAmber;
    case EvCat::kSignal: return pal::kRed;
    case EvCat::kProcess: return pal::kText;
    case EvCat::kThread: return pal::kTeal;
  }
  return pal::kText;
}

int cat_rank(EvCat c) {  // which colour wins when several events share a pixel
  switch (c) {
    case EvCat::kSignal: return 6;
    case EvCat::kThread: return 5;
    case EvCat::kOutput: return 4;
    case EvCat::kProcess: return 3;
    case EvCat::kClock: return 2;
    case EvCat::kShaping: return 1;
    default: return 0;
  }
}

const char* cat_name(EvCat c) {
  switch (c) {
    case EvCat::kCall: return "system call, answered from the trace";
    case EvCat::kShaping: return "system call, performed again (memory, signals)";
    case EvCat::kOutput: return "output";
    case EvCat::kClock: return "clock read (rdtsc)";
    case EvCat::kSignal: return "signal";
    case EvCat::kProcess: return "exec / exit";
    case EvCat::kThread: return "thread switch or new thread";
  }
  return "";
}

std::string with_commas(uint64_t v) {
  std::string s = std::to_string(v);
  for (int i = static_cast<int>(s.size()) - 3; i > 0; i -= 3) s.insert(static_cast<size_t>(i), ",");
  return s;
}

std::string base_name(const std::string& p) { return p.substr(p.find_last_of('/') + 1); }

// A small C/C++ tokenizer for colouring source lines.
const std::set<std::string>& keywords() {
  static const std::set<std::string> k = {
      "if", "else", "for", "while", "do", "return", "switch", "case", "default", "break", "continue",
      "goto", "struct", "union", "enum", "typedef", "static", "extern", "const", "volatile", "inline",
      "sizeof", "class", "public", "private", "protected", "namespace", "using", "template", "typename",
      "new", "delete", "this", "true", "false", "nullptr", "NULL", "auto", "register", "restrict",
      "constexpr", "virtual", "override", "operator", "try", "catch", "throw", "noexcept", "static_cast",
      "reinterpret_cast", "const_cast", "dynamic_cast", "__attribute__"};
  return k;
}
const std::set<std::string>& types() {
  static const std::set<std::string> t = {
      "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "bool", "size_t",
      "ssize_t", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
      "FILE", "pid_t", "off_t", "time_t", "sig_atomic_t", "std", "string", "vector"};
  return t;
}

std::vector<std::pair<int, ImU32>> color_runs(const std::string& line, bool* in_comment) {
  std::vector<std::pair<int, ImU32>> runs;  // (start, colour); a run lasts until the next start
  size_t i = 0, n = line.size();
  auto mark = [&](size_t at, ImU32 c) { runs.push_back({static_cast<int>(at), c}); };
  size_t first = line.find_first_not_of(" \t");
  if (!*in_comment && first != std::string::npos && line[first] == '#') {
    mark(0, pal::kPreproc);
    return runs;
  }
  while (i < n) {
    if (*in_comment) {
      mark(i, pal::kComment);
      size_t end = line.find("*/", i);
      if (end == std::string::npos) return runs;
      *in_comment = false;
      i = end + 2;
      continue;
    }
    char c = line[i];
    if (c == '/' && i + 1 < n && line[i + 1] == '/') {
      mark(i, pal::kComment);
      return runs;
    }
    if (c == '/' && i + 1 < n && line[i + 1] == '*') {
      *in_comment = true;
      continue;
    }
    if (c == '"' || c == '\'') {
      mark(i, pal::kString);
      size_t j = i + 1;
      while (j < n && line[j] != c) j += line[j] == '\\' ? 2 : 1;
      i = std::min(n, j + 1);
      continue;
    }
    if (isdigit(static_cast<unsigned char>(c))) {
      mark(i, pal::kNumber);
      while (i < n && (isalnum(static_cast<unsigned char>(line[i])) || line[i] == '.' || line[i] == 'x')) ++i;
      continue;
    }
    if (isalpha(static_cast<unsigned char>(c)) || c == '_') {
      size_t j = i;
      while (j < n && (isalnum(static_cast<unsigned char>(line[j])) || line[j] == '_')) ++j;
      std::string w = line.substr(i, j - i);
      if (keywords().count(w)) mark(i, pal::kKeyword);
      else if (types().count(w)) mark(i, pal::kType);
      else mark(i, pal::kText);
      i = j;
      continue;
    }
    mark(i, pal::kText);
    ++i;
  }
  return runs;
}

// Mnemonic colour in the disassembly.
ImU32 mnemonic_color(const Insn& i) {
  if (i.is_call) return pal::kPurple;
  if (i.is_ret) return pal::kRed;
  if (i.is_branch) return pal::kBlue;
  if (i.text.rfind("syscall", 0) == 0) return pal::kAmber;
  return pal::kText;
}

void dot(ImDrawList* dl, ImVec2 c, float r, ImU32 col) { dl->AddCircleFilled(c, r, col, 16); }

}  // namespace

App::App(Engine& engine, const Fonts& fonts) : eng_(engine), fonts_(fonts) {}

bool App::animating() const { return snap_.busy || frames_after_change_ > 0 || !snap_.ready; }

std::string App::title() const {
  std::string t = "tapedeck studio";
  if (!eng_.trace_dir().empty()) {
    std::string d = eng_.trace_dir();
    while (!d.empty() && d.back() == '/') d.pop_back();
    t += "  ·  " + base_name(d);
  }
  return t;
}

void App::post(Cmd c, uint64_t a, int64_t b, const std::string& label) {
  if (snap_.busy && c != Cmd::kToggleBreakpoint && c != Cmd::kToggleWatch) return;
  eng_.post({c, a, b, label});
}

void App::refresh() {
  uint64_t s = eng_.serial();
  if (s == serial_) {
    if (frames_after_change_ > 0) --frames_after_change_;
    return;
  }
  serial_ = s;
  Snapshot next = eng_.snapshot();
  bool moved = next.moment.event != snap_.moment.event || next.regs.rip != snap_.regs.rip ||
               next.moment.ticks != snap_.moment.ticks || next.selected_frame != snap_.selected_frame;
  snap_ = std::move(next);
  frames_after_change_ = 4;
  if (moved) {
    scroll_source_ = scroll_disasm_ = scroll_events_ = true;
  }
  insns_ = disassemble(snap_.code.data(), snap_.code.size(), snap_.code_addr);
}

void App::shortcuts() {
  ImGuiIO& io = ImGui::GetIO();
  if (io.WantTextInput || !snap_.ready) return;
  if (ImGui::IsKeyChordPressed(ImGuiKey_F5)) post(Cmd::kCont);
  if (ImGui::IsKeyChordPressed(ImGuiMod_Shift | ImGuiKey_F5)) post(Cmd::kReverseCont);
  if (ImGui::IsKeyChordPressed(ImGuiKey_F10)) post(Cmd::kNextLine);
  if (ImGui::IsKeyChordPressed(ImGuiMod_Shift | ImGuiKey_F10)) post(Cmd::kPrevLine);
  if (ImGui::IsKeyChordPressed(ImGuiKey_F11)) post(Cmd::kStep);
  if (ImGui::IsKeyChordPressed(ImGuiMod_Shift | ImGuiKey_F11)) post(Cmd::kReverseStep);
  if (ImGui::IsKeyChordPressed(ImGuiKey_Home)) post(Cmd::kRestart);
  if (ImGui::IsKeyChordPressed(ImGuiKey_End)) post(Cmd::kToEnd);
  if (ImGui::IsKeyChordPressed(ImGuiKey_F9) && snap_.have_regs) post(Cmd::kToggleBreakpoint, snap_.regs.rip);
}

bool App::icon_button(const char* id, Icon icon, const char* tip, const char* key, bool enabled, bool accent) {
  ImGui::PushID(id);
  ImGui::BeginDisabled(!enabled);
  bool pressed = ImGui::Button("##b", ImVec2(42, 34));
  ImGui::EndDisabled();
  ImVec2 a = ImGui::GetItemRectMin(), b = ImGui::GetItemRectMax();
  ImVec2 c((a.x + b.x) * 0.5f, (a.y + b.y) * 0.5f);
  ImDrawList* dl = ImGui::GetWindowDrawList();
  ImU32 col = !enabled ? pal::kFaint : accent ? pal::kAmber : pal::kText;
  auto right = [&](float x) { dl->AddTriangleFilled(ImVec2(x - 5, c.y - 6), ImVec2(x - 5, c.y + 6), ImVec2(x + 5, c.y), col); };
  auto left = [&](float x) { dl->AddTriangleFilled(ImVec2(x + 5, c.y - 6), ImVec2(x + 5, c.y + 6), ImVec2(x - 5, c.y), col); };
  auto bar = [&](float x) { dl->AddRectFilled(ImVec2(x - 1.2f, c.y - 6), ImVec2(x + 1.2f, c.y + 6), col, 1); };
  auto arc = [&](bool forward) {
    float d = forward ? 1.0f : -1.0f;
    ImVec2 p0(c.x - 7 * d, c.y + 1), p1(c.x - 5 * d, c.y - 8), p2(c.x + 5 * d, c.y - 8), p3(c.x + 7 * d, c.y + 1);
    dl->AddBezierCubic(p0, p1, p2, p3, col, 2.0f, 16);
    dl->AddTriangleFilled(ImVec2(c.x + 7 * d, c.y + 5), ImVec2(c.x + 3 * d, c.y - 1), ImVec2(c.x + 10.5f * d, c.y - 1), col);
    dot(dl, ImVec2(c.x, c.y + 6), 2.0f, col);
  };
  switch (icon) {
    case Icon::kRestart: bar(c.x - 9); left(c.x - 2); left(c.x + 6); break;
    case Icon::kReverseCont: left(c.x - 4); left(c.x + 5); break;
    case Icon::kPrevLine: arc(false); break;
    case Icon::kReverseStep: bar(c.x - 6); left(c.x + 3); break;
    case Icon::kStep: right(c.x - 3); bar(c.x + 6); break;
    case Icon::kNextLine: arc(true); break;
    case Icon::kCont: right(c.x - 5); right(c.x + 4); break;
    case Icon::kEnd: right(c.x - 6); right(c.x + 2); bar(c.x + 9); break;
  }
  if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) ImGui::SetTooltip("%s   %s", tip, key);
  ImGui::PopID();
  return pressed;
}

void App::toolbar() {
  ImGuiViewport* vp = ImGui::GetMainViewport();
  ImGuiWindowFlags flags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoDecoration;
  ImGui::PushStyleColor(ImGuiCol_WindowBg, pal::v4(pal::kBg));
  ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0);
  ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14, 8));
  if (ImGui::BeginViewportSideBar("##toolbar", vp, ImGuiDir_Up, 50, flags)) {
    // Brand.
    ImGui::PushFont(fonts_.bold, 17.0f);
    ImGui::AlignTextToFramePadding();
    ImVec2 p = ImGui::GetCursorScreenPos();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    // A tiny cassette: two reels.
    float y = p.y + 17;
    dl->AddRect(ImVec2(p.x, y - 9), ImVec2(p.x + 26, y + 9), pal::kAmber, 3, 0, 1.6f);
    dl->AddCircle(ImVec2(p.x + 8, y), 3.5f, pal::kAmber, 12, 1.6f);
    dl->AddCircle(ImVec2(p.x + 18, y), 3.5f, pal::kAmber, 12, 1.6f);
    ImGui::Dummy(ImVec2(32, 1));
    ImGui::SameLine();
    ImGui::TextUnformatted("tapedeck");
    ImGui::PopFont();
    ImGui::SameLine(0, 6);
    ImGui::PushStyleColor(ImGuiCol_Text, pal::v4(pal::kMuted));
    ImGui::TextUnformatted("studio");
    ImGui::PopStyleColor();

    // Transport, centred.
    bool ok = snap_.ready && !snap_.busy;
    bool back = ok && snap_.can_reverse;
    float group_w = 8 * 42 + 7 * 6 + 2 * 14;
    ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 24, (ImGui::GetWindowWidth() - group_w) * 0.5f));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(6, 6));
    if (icon_button("restart", Icon::kRestart, "Back to the start", "Home", back)) post(Cmd::kRestart);
    ImGui::SameLine();
    if (icon_button("rcont", Icon::kReverseCont, "Run backwards to the previous breakpoint or watchpoint", "Shift+F5", back, true)) post(Cmd::kReverseCont);
    ImGui::SameLine();
    if (icon_button("rline", Icon::kPrevLine, "Previous line", "Shift+F10", back)) post(Cmd::kPrevLine);
    ImGui::SameLine();
    if (icon_button("rstep", Icon::kReverseStep, "Step back one instruction", "Shift+F11", back)) post(Cmd::kReverseStep);
    ImGui::SameLine(0, 20);
    if (icon_button("step", Icon::kStep, "Step one instruction", "F11", ok && !snap_.at_end)) post(Cmd::kStep);
    ImGui::SameLine();
    if (icon_button("line", Icon::kNextLine, "Next line (steps over calls)", "F10", ok && !snap_.at_end)) post(Cmd::kNextLine);
    ImGui::SameLine();
    if (icon_button("cont", Icon::kCont, "Run to the next breakpoint or watchpoint", "F5", ok && !snap_.at_end, true)) post(Cmd::kCont);
    ImGui::SameLine();
    if (icon_button("end", Icon::kEnd, "Run to the end of the recording", "End", ok && !snap_.at_end)) post(Cmd::kToEnd);
    ImGui::PopStyleVar();

    // Position, right-aligned.
    if (snap_.ready) {
      size_t total = eng_.events().size();
      std::string pos = snap_.at_end ? "end of recording" : td::strprintf("event %zu / %zu", snap_.moment.event, total);
      std::string ticks = with_commas(snap_.moment.ticks) + " branches";
      float w = ImGui::CalcTextSize(pos.c_str()).x + ImGui::CalcTextSize(ticks.c_str()).x + 30;
      ImGui::SameLine(ImGui::GetWindowWidth() - w - 14);
      ImGui::AlignTextToFramePadding();
      ImGui::TextUnformatted(pos.c_str());
      ImGui::SameLine(0, 14);
      ImGui::PushStyleColor(ImGuiCol_Text, pal::v4(pal::kMuted));
      ImGui::TextUnformatted(ticks.c_str());
      ImGui::PopStyleColor();
    }
  }
  ImGui::End();
  ImGui::PopStyleVar(2);
  ImGui::PopStyleColor();
}

void App::status_bar() {
  ImGuiViewport* vp = ImGui::GetMainViewport();
  ImGuiWindowFlags flags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoDecoration;
  ImGui::PushStyleColor(ImGuiCol_WindowBg, pal::v4(pal::kBg));
  ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0);
  ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14, 5));
  if (ImGui::BeginViewportSideBar("##status", vp, ImGuiDir_Down, 30, flags)) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    if (snap_.busy || !snap_.ready) {
      ImVec2 p = ImGui::GetCursorScreenPos();
      float t = static_cast<float>(ImGui::GetTime());
      ImVec2 c(p.x + 8, p.y + 10);
      dl->PathArcTo(c, 6, t * 6.0f, t * 6.0f + 4.2f, 16);
      dl->PathStroke(pal::kAmber, 0, 2.0f);
      ImGui::Dummy(ImVec2(20, 1));
      ImGui::SameLine();
      ImGui::TextUnformatted(snap_.busy_what.empty() ? "Working" : snap_.busy_what.c_str());
    } else {
      ImU32 col = snap_.status_is_error || snap_.diverged ? pal::kRed : pal::kText;
      ImVec2 p = ImGui::GetCursorScreenPos();
      dot(dl, ImVec2(p.x + 5, p.y + 10), 4, snap_.diverged ? pal::kRed : snap_.at_end ? pal::kMuted : pal::kAmber);
      ImGui::Dummy(ImVec2(14, 1));
      ImGui::SameLine();
      ImGui::PushStyleColor(ImGuiCol_Text, pal::v4(col));
      ImGui::TextUnformatted(snap_.diverged ? snap_.divergence.c_str() : snap_.status.c_str());
      ImGui::PopStyleColor();
    }
    if (snap_.ready) {
      auto count = [](size_t n, const char* one, const char* many) {
        return td::strprintf("%zu %s", n, n == 1 ? one : many);
      };
      std::string right = count(snap_.checkpoints, "checkpoint", "checkpoints") + "   " +
                          count(snap_.breakpoints.size(), "breakpoint", "breakpoints") + "   " +
                          count(snap_.watches.size(), "watchpoint", "watchpoints") +
                          td::strprintf("   last move %.1f ms", snap_.op_ms);
      float w = ImGui::CalcTextSize(right.c_str()).x;
      ImGui::SameLine(ImGui::GetWindowWidth() - w - 14);
      ImGui::PushStyleColor(ImGuiCol_Text, pal::v4(pal::kMuted));
      ImGui::TextUnformatted(right.c_str());
      ImGui::PopStyleColor();
    }
  }
  ImGui::End();
  ImGui::PopStyleVar(2);
  ImGui::PopStyleColor();
}

void App::dock_layout(ImGuiID dock) {
  ImGuiViewport* vp = ImGui::GetMainViewport();
  ImGui::DockBuilderRemoveNode(dock);
  ImGui::DockBuilderAddNode(dock, ImGuiDockNodeFlags_DockSpace);
  ImGui::DockBuilderSetNodeSize(dock, vp->WorkSize);
  ImGuiID top = 0, rest = 0, bottom = 0, middle = 0, src = 0, mid2 = 0, right = 0, dis = 0, regs = 0, stack = 0, bl = 0, br = 0;
  ImGui::DockBuilderSplitNode(dock, ImGuiDir_Up, 0.16f, &top, &rest);
  ImGui::DockBuilderSplitNode(rest, ImGuiDir_Down, 0.33f, &bottom, &middle);
  ImGui::DockBuilderSplitNode(middle, ImGuiDir_Left, 0.45f, &src, &mid2);
  ImGui::DockBuilderSplitNode(mid2, ImGuiDir_Right, 0.38f, &right, &dis);
  ImGui::DockBuilderSplitNode(right, ImGuiDir_Up, 0.6f, &regs, &stack);
  ImGui::DockBuilderSplitNode(bottom, ImGuiDir_Left, 0.55f, &bl, &br);
  ImGui::DockBuilderDockWindow("Timeline", top);
  ImGui::DockBuilderDockWindow("Source", src);
  ImGui::DockBuilderDockWindow("Disassembly", dis);
  ImGui::DockBuilderDockWindow("Registers", regs);
  ImGui::DockBuilderDockWindow("Call stack", stack);
  ImGui::DockBuilderDockWindow("Events", bl);
  ImGui::DockBuilderDockWindow("Output", bl);
  ImGui::DockBuilderDockWindow("Memory", bl);
  ImGui::DockBuilderDockWindow("Variables", br);
  ImGui::DockBuilderFinish(dock);
}

void App::timeline_window() {
  ImGui::Begin("Timeline", nullptr, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
  const auto& ev = eng_.events();
  double n = static_cast<double>(ev.size());
  ImDrawList* dl = ImGui::GetWindowDrawList();
  ImVec2 p0 = ImGui::GetCursorScreenPos();
  ImVec2 avail = ImGui::GetContentRegionAvail();
  float w = std::max(avail.x, 50.0f);
  float h = std::max(avail.y, 44.0f);
  ImGui::InvisibleButton("##tl", ImVec2(w, h), ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight);
  bool hovered = ImGui::IsItemHovered();
  ImGuiIO& io = ImGui::GetIO();
  if (tl_hi_ <= tl_lo_ || tl_hi_ > n || n <= 0) {
    tl_lo_ = 0;
    tl_hi_ = std::max(n, 1.0);
  }
  double span = tl_hi_ - tl_lo_;
  auto x_of = [&](double i) { return p0.x + static_cast<float>((i - tl_lo_) / span) * w; };
  auto i_of = [&](float x) { return tl_lo_ + (x - p0.x) / w * span; };

  if (hovered && io.MouseWheel != 0 && n > 0) {
    double at = i_of(io.MousePos.x);
    double f = io.MouseWheel > 0 ? 0.8 : 1.25;
    double nlo = at - (at - tl_lo_) * f, nhi = at + (tl_hi_ - at) * f;
    if (nhi - nlo < 8) nhi = nlo + 8;
    tl_lo_ = std::max(0.0, nlo);
    tl_hi_ = std::min(n, nhi);
    span = tl_hi_ - tl_lo_;
  }
  if (ImGui::IsItemActive() && ImGui::IsMouseDragging(ImGuiMouseButton_Right)) {
    double d = io.MouseDelta.x / w * span;
    double nlo = std::clamp(tl_lo_ - d, 0.0, std::max(0.0, n - span));
    tl_lo_ = nlo;
    tl_hi_ = nlo + span;
  }

  float lane_top = p0.y + 18, lane_bot = p0.y + h - 4;
  dl->AddRectFilled(ImVec2(p0.x, lane_top - 4), ImVec2(p0.x + w, lane_bot), pal::kBg, 5);
  // The part already replayed.
  double cur = static_cast<double>(snap_.at_end ? ev.size() : snap_.moment.event);
  float xc = std::clamp(x_of(cur), p0.x, p0.x + w);
  dl->AddRectFilled(ImVec2(p0.x, lane_top - 4), ImVec2(xc, lane_bot), pal::kAmberSoft, 5);

  // Ruler.
  double step = 1;
  while (step / span * w < 90) step *= (static_cast<int>(std::log10(step) * 3) % 3 == 1) ? 2.5 : 2;
  for (double t = std::ceil(tl_lo_ / step) * step; t <= tl_hi_; t += step) {
    float x = x_of(t);
    dl->AddLine(ImVec2(x, p0.y + 12), ImVec2(x, p0.y + 16), pal::kFaint);
    std::string label = with_commas(static_cast<uint64_t>(t));
    dl->AddText(ImVec2(x + 3, p0.y), pal::kFaint, label.c_str());
  }

  // Events: one bar per pixel column, coloured by the most notable event in it.
  float lane_h = lane_bot - lane_top - 6;
  int cols = static_cast<int>(w);
  for (int px = 0; px < cols && n > 0; ++px) {
    double a = i_of(p0.x + static_cast<float>(px)), b = i_of(p0.x + static_cast<float>(px + 1));
    size_t ia = static_cast<size_t>(std::max(0.0, std::floor(a)));
    size_t ib = static_cast<size_t>(std::min(n, std::ceil(b)));
    if (ib <= ia) continue;
    if (ib - ia > 1 || std::floor(a) != std::floor(b) || px == 0 || static_cast<size_t>(std::floor(i_of(p0.x + static_cast<float>(px - 1)))) != ia) {
      int best = -1;
      EvCat bc = EvCat::kCall;
      for (size_t i = ia; i < ib && i < ev.size(); i += std::max<size_t>(1, (ib - ia) / 64)) {
        EvCat c = category(ev[i]);
        if (cat_rank(c) > best) {
          best = cat_rank(c);
          bc = c;
        }
      }
      float bar = lane_h * (bc == EvCat::kSignal || bc == EvCat::kOutput ? 1.0f : bc == EvCat::kCall ? 0.55f : 0.78f);
      float x = p0.x + static_cast<float>(px);
      float thick = std::max(1.0f, std::min(6.0f, static_cast<float>(w / span) - 1.0f));
      ImU32 col = cat_color(bc);
      if (static_cast<double>(ia) >= cur) col = (col & 0x00ffffff) | (110u << 24);  // the future, dimmed
      dl->AddRectFilled(ImVec2(x, lane_bot - 3 - bar), ImVec2(x + thick, lane_bot - 3), col, 1);
    }
  }

  // Playhead.
  if (cur >= tl_lo_ && cur <= tl_hi_) {
    dl->AddLine(ImVec2(xc, p0.y + 14), ImVec2(xc, lane_bot), pal::kAmber, 2.0f);
    dl->AddTriangleFilled(ImVec2(xc - 6, p0.y + 10), ImVec2(xc + 6, p0.y + 10), ImVec2(xc, p0.y + 17), pal::kAmber);
  }

  if (hovered && n > 0) {
    size_t i = static_cast<size_t>(std::clamp(i_of(io.MousePos.x), 0.0, n - 1));
    float x = x_of(static_cast<double>(i) + 0.5);
    dl->AddLine(ImVec2(x, lane_top), ImVec2(x, lane_bot), IM_COL32(255, 255, 255, 60));
    ImGui::BeginTooltip();
    ImGui::PushStyleColor(ImGuiCol_Text, pal::v4(cat_color(category(ev[i]))));
    ImGui::Text("event %zu  ·  %s", i, cat_name(category(ev[i])));
    ImGui::PopStyleColor();
    ImGui::PushFont(fonts_.mono, 14.0f);
    ImGui::TextUnformatted(td::format_event(ev[i]).c_str());
    ImGui::PopFont();
    if (ev[i].ticks != td::kNoTicks) ImGui::TextDisabled("after %s conditional branches", with_commas(ev[i].ticks).c_str());
    ImGui::TextDisabled("click to travel here, wheel to zoom, right-drag to pan");
    ImGui::EndTooltip();
    if (ImGui::IsMouseReleased(ImGuiMouseButton_Left) && !ImGui::IsMouseDragPastThreshold(ImGuiMouseButton_Left)) {
      post(Cmd::kRunToEvent, i);
    }
  }
  ImGui::End();
}

void App::events_window() {
  ImGui::Begin("Events");
  const auto& ev = eng_.events();
  size_t cur = snap_.at_end ? ev.size() : snap_.moment.event;
  ImGuiTableFlags tf = ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
                       ImGuiTableFlags_SizingFixedFit | ImGuiTableFlags_Resizable;
  // A thread column, only for recordings with more than one thread. (The
  // event list does not change, so this is worked out once.)
  static const void* scanned = nullptr;
  static bool threaded = false;
  if (scanned != ev.data()) {
    scanned = ev.data();
    threaded = std::any_of(ev.begin(), ev.end(),
                           [](const Event& x) { return x.kind == EventKind::kThreadStart && !x.new_process; });
  }
  int cols = threaded ? 4 : 3;
  if (ImGui::BeginTable(threaded ? "events-threads" : "events", cols, tf)) {
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 56);
    ImGui::TableSetupColumn("branches", ImGuiTableColumnFlags_WidthFixed, 96);
    if (threaded) ImGui::TableSetupColumn("thread", ImGuiTableColumnFlags_WidthFixed, 64);
    ImGui::TableSetupColumn("event", ImGuiTableColumnFlags_WidthStretch);
    ImGui::TableHeadersRow();
    ImGuiListClipper clip;
    clip.Begin(static_cast<int>(ev.size()));
    if (scroll_events_ && cur < ev.size()) clip.IncludeItemByIndex(static_cast<int>(cur));
    ImGui::PushFont(fonts_.mono, 14.0f);
    while (clip.Step()) {
      for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
        size_t ui = static_cast<size_t>(i);
        const Event& e = ev[ui];
        ImGui::TableNextRow();
        bool next = ui == cur;
        if (next) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, pal::kAmberSoft);
        ImU32 tc = ui >= cur ? pal::kMuted : pal::kText;
        ImGui::TableSetColumnIndex(0);
        ImGui::PushID(i);
        if (ImGui::Selectable("##row", false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) {
          post(Cmd::kRunToEvent, ui);
        }
        ImGui::PopID();
        if (scroll_events_ && next) ImGui::SetScrollHereY(0.35f);
        ImGui::SameLine();
        ImGui::PushStyleColor(ImGuiCol_Text, pal::v4(next ? pal::kAmber : pal::kFaint));
        ImGui::Text("%d", i);
        ImGui::PopStyleColor();
        ImGui::TableSetColumnIndex(1);
        ImGui::PushStyleColor(ImGuiCol_Text, pal::v4(pal::kFaint));
        ImGui::TextUnformatted(e.ticks == td::kNoTicks ? "-" : with_commas(e.ticks).c_str());
        ImGui::PopStyleColor();
        if (threaded) {
          // The thread the event happens on (a new thread is announced by its parent).
          ImGui::TableSetColumnIndex(2);
          ImGui::PushStyleColor(ImGuiCol_Text, pal::v4(pal::kTeal));
          ImGui::Text("%u", e.kind == EventKind::kThreadStart ? e.parent_tid : e.tid);
          ImGui::PopStyleColor();
        }
        ImGui::TableSetColumnIndex(cols - 1);
        ImVec2 p = ImGui::GetCursorScreenPos();
        dot(ImGui::GetWindowDrawList(), ImVec2(p.x + 4, p.y + ImGui::GetTextLineHeight() * 0.5f), 3.5f,
            cat_color(category(e)));
        ImGui::Dummy(ImVec2(12, 1));
        ImGui::SameLine(0, 2);
        ImGui::PushStyleColor(ImGuiCol_Text, pal::v4(tc));
        ImGui::TextUnformatted(td::format_event(e).c_str());
        ImGui::PopStyleColor();
      }
    }
    ImGui::PopFont();
    ImGui::EndTable();
  }
  scroll_events_ = false;
  ImGui::End();
}

void App::load_source(const std::string& file) {
  src_file_ = file;
  src_lines_.clear();
  src_tokens_.clear();
  std::istringstream in(eng_.debug().source(file));
  std::string line;
  bool in_comment = false;
  while (std::getline(in, line)) {
    for (char& ch : line) {
      if (ch == '\t') ch = ' ';
    }
    std::vector<Token> toks;
    auto runs = color_runs(line, &in_comment);
    for (size_t r = 0; r < runs.size(); ++r) {
      int end = r + 1 < runs.size() ? runs[r + 1].first : static_cast<int>(line.size());
      if (end > runs[r].first) toks.push_back({runs[r].first, end - runs[r].first, runs[r].second});
    }
    src_lines_.push_back(line);
    src_tokens_.push_back(std::move(toks));
  }
  src_line_addr_.assign(src_lines_.size() + 2, 0);
  for (const auto& [ln, addr] : eng_.debug().file_lines(file)) {
    if (ln > 0 && static_cast<size_t>(ln) < src_line_addr_.size()) src_line_addr_[static_cast<size_t>(ln)] = addr;
  }
}

void App::source_window() {
  ImGui::Begin("Source");
  const Frame* f = nullptr;
  if (!snap_.frames.empty()) f = &snap_.frames[static_cast<size_t>(std::clamp(snap_.selected_frame, 0, static_cast<int>(snap_.frames.size()) - 1))];
  if (!f || !f->has_loc) {
    ImGui::PushStyleColor(ImGuiCol_Text, pal::v4(pal::kMuted));
    if (snap_.at_end) {
      ImGui::TextWrapped("The program has ended. Run backwards (Shift+F5) or click the timeline to travel back.");
    } else if (f) {
      ImGui::TextWrapped("No source for %s. The disassembly shows where the program is.",
                         f->function.empty() ? "this code" : f->function.c_str());
    } else {
      ImGui::TextUnformatted("No source here.");
    }
    ImGui::PopStyleColor();
    ImGui::End();
    return;
  }
  if (f->loc.file != src_file_) load_source(f->loc.file);
  int cur_line = f->loc.line;
  // After "who wrote it?", tag the line of the instruction that does the write.
  int wrote_line = 0;
  if (snap_.wrote_at && snap_.selected_frame == 0) {
    SourceLoc wl;
    if (eng_.debug().lookup(snap_.wrote_at, &wl) && wl.file == f->loc.file) wrote_line = wl.line;
  }
  ImGui::PushFont(fonts_.bold, 0.0f);
  ImGui::TextUnformatted(base_name(f->loc.file).c_str());
  ImGui::PopFont();
  ImGui::SameLine();
  ImGui::TextDisabled("%s, line %d", f->function.c_str(), cur_line);
  ImGui::Separator();

  ImGui::BeginChild("##src", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_HorizontalScrollbar);
  ImGui::PushFont(fonts_.mono, 15.0f);
  float lh = ImGui::GetTextLineHeightWithSpacing();
  ImDrawList* dl = ImGui::GetWindowDrawList();
  float gutter = 22, numw = ImGui::CalcTextSize("0000").x + 14;
  ImU32 cur_col = snap_.selected_frame == 0 ? pal::kAmber : pal::kBlue;
  ImU32 cur_soft = snap_.selected_frame == 0 ? pal::kAmberSoft : pal::kBlueSoft;
  ImGuiListClipper clip;
  clip.Begin(static_cast<int>(src_lines_.size()), lh);
  if (scroll_source_ && cur_line > 0) clip.IncludeItemByIndex(cur_line - 1);
  while (clip.Step()) {
    for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
      int ln = i + 1;
      ImVec2 p = ImGui::GetCursorScreenPos();
      float row_w = std::max(ImGui::GetContentRegionAvail().x, ImGui::GetWindowWidth());
      uint64_t addr = static_cast<size_t>(ln) < src_line_addr_.size() ? src_line_addr_[static_cast<size_t>(ln)] : 0;
      bool has_bp = addr && snap_.breakpoints.count(addr);
      if (ln == cur_line) {
        dl->AddRectFilled(ImVec2(p.x, p.y), ImVec2(p.x + row_w, p.y + lh), cur_soft);
        dl->AddRectFilled(ImVec2(p.x, p.y), ImVec2(p.x + 3, p.y + lh), cur_col);
        if (scroll_source_) ImGui::SetScrollHereY(0.4f);
      }
      if (ln == wrote_line && wrote_line != cur_line) {
        dl->AddRect(ImVec2(p.x + 1, p.y), ImVec2(p.x + row_w - 1, p.y + lh), pal::kAmber, 3, 0, 1.5f);
      }
      ImGui::PushID(i);
      ImGui::InvisibleButton("##g", ImVec2(gutter, lh));
      if (addr && ImGui::IsItemHovered()) {
        if (!has_bp) dot(dl, ImVec2(p.x + gutter * 0.5f + 2, p.y + lh * 0.5f), 4.5f, IM_COL32(255, 107, 107, 90));
        ImGui::SetTooltip("%s breakpoint on line %d", has_bp ? "Remove the" : "Set a", ln);
      }
      if (addr && ImGui::IsItemClicked()) post(Cmd::kToggleBreakpoint, addr);
      ImGui::PopID();
      if (has_bp) dot(dl, ImVec2(p.x + gutter * 0.5f + 2, p.y + lh * 0.5f), 5.0f, pal::kRed);
      std::string num = std::to_string(ln);
      float nx = p.x + gutter + numw - 10 - ImGui::CalcTextSize(num.c_str()).x;
      dl->AddText(ImVec2(nx, p.y + 1), ln == cur_line ? cur_col : pal::kFaint, num.c_str());
      float tx = p.x + gutter + numw;
      const std::string& text = src_lines_[static_cast<size_t>(i)];
      for (const Token& t : src_tokens_[static_cast<size_t>(i)]) {
        const char* s = text.c_str() + t.start;
        dl->AddText(ImVec2(tx, p.y + 1), t.col, s, s + t.len);
        tx += ImGui::CalcTextSize(s, s + t.len).x;
      }
      if (ln == wrote_line) {
        const char* tag = "    <- this line writes it";
        dl->AddText(ImVec2(tx, p.y + 1), pal::kAmber, tag);
        tx += ImGui::CalcTextSize(tag).x;
      }
      ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + lh));
      ImGui::Dummy(ImVec2(tx - p.x + 20, 0));
      ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + lh));
    }
  }
  ImGui::Dummy(ImVec2(1, lh));
  ImGui::PopFont();
  ImGui::EndChild();
  scroll_source_ = false;
  ImGui::End();
}

void App::disasm_window() {
  ImGui::Begin("Disassembly");
  if (insns_.empty()) {
    ImGui::TextDisabled(snap_.at_end ? "The program has ended." : "No code to show here.");
    ImGui::End();
    return;
  }
  uint64_t pc = snap_.have_regs ? snap_.regs.rip : 0;
  std::string fn = eng_.debug().symbolize(snap_.code_addr);
  ImGui::PushFont(fonts_.bold, 0.0f);
  ImGui::TextUnformatted(fn.empty() ? "code" : fn.c_str());
  ImGui::PopFont();
  ImGui::Separator();
  ImGui::BeginChild("##dis", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_HorizontalScrollbar);
  ImGui::PushFont(fonts_.mono, 14.0f);
  float lh = ImGui::GetTextLineHeightWithSpacing();
  ImDrawList* dl = ImGui::GetWindowDrawList();
  float gutter = 34;
  ImGuiListClipper clip;
  clip.Begin(static_cast<int>(insns_.size()), lh);
  int pc_row = -1;
  for (size_t i = 0; i < insns_.size(); ++i) {
    if (insns_[i].addr == pc) pc_row = static_cast<int>(i);
  }
  if (scroll_disasm_ && pc_row >= 0) clip.IncludeItemByIndex(pc_row);
  while (clip.Step()) {
    for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
      const Insn& in = insns_[static_cast<size_t>(i)];
      ImVec2 p = ImGui::GetCursorScreenPos();
      float row_w = std::max(ImGui::GetContentRegionAvail().x, ImGui::GetWindowWidth());
      bool is_pc = in.addr == pc;
      bool has_bp = snap_.breakpoints.count(in.addr) != 0;
      bool wrote = snap_.wrote_at && in.addr == snap_.wrote_at;
      if (is_pc) {
        dl->AddRectFilled(p, ImVec2(p.x + row_w, p.y + lh), pal::kAmberSoft);
        if (scroll_disasm_) ImGui::SetScrollHereY(0.4f);
      }
      if (wrote) dl->AddRect(p, ImVec2(p.x + row_w, p.y + lh), pal::kAmber, 3, 0, 1.5f);
      ImGui::PushID(i);
      ImGui::InvisibleButton("##g", ImVec2(gutter, lh));
      if (ImGui::IsItemClicked()) post(Cmd::kToggleBreakpoint, in.addr);
      if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s breakpoint at 0x%llx", has_bp ? "Remove the" : "Set a", static_cast<unsigned long long>(in.addr));
      ImGui::PopID();
      if (has_bp) dot(dl, ImVec2(p.x + 9, p.y + lh * 0.5f), 5.0f, pal::kRed);
      if (is_pc) {
        float y = p.y + lh * 0.5f;
        dl->AddTriangleFilled(ImVec2(p.x + 18, y - 5), ImVec2(p.x + 18, y + 5), ImVec2(p.x + 27, y), pal::kAmber);
      }
      float x = p.x + gutter;
      std::string addr = td::strprintf("%012llx", static_cast<unsigned long long>(in.addr));
      dl->AddText(ImVec2(x, p.y + 1), pal::kFaint, addr.c_str());
      x += ImGui::CalcTextSize("000000000000").x + 18;
      size_t sp = in.text.find(' ');
      std::string mn = in.text.substr(0, sp);
      std::string ops = sp == std::string::npos ? "" : in.text.substr(sp + 1);
      dl->AddText(ImVec2(x, p.y + 1), mnemonic_color(in), mn.c_str());
      x += ImGui::CalcTextSize("mmmmmmmm").x;
      dl->AddText(ImVec2(x, p.y + 1), pal::kText, ops.c_str());
      x += ImGui::CalcTextSize(ops.c_str()).x;
      if (in.target) {
        std::string sym = eng_.debug().symbolize(in.target);
        if (!sym.empty()) {
          std::string note = "  <" + sym + ">";
          dl->AddText(ImVec2(x, p.y + 1), pal::kMuted, note.c_str());
          x += ImGui::CalcTextSize(note.c_str()).x;
        }
      }
      if (wrote) {
        const char* tag = "  <- this instruction writes it";
        dl->AddText(ImVec2(x, p.y + 1), pal::kAmber, tag);
        x += ImGui::CalcTextSize(tag).x;
      }
      ImGui::SetCursorScreenPos(ImVec2(p.x + gutter, p.y));
      ImGui::Dummy(ImVec2(x - p.x - gutter + 20, lh));
      ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + lh));
    }
  }
  ImGui::Dummy(ImVec2(1, lh));
  ImGui::PopFont();
  ImGui::EndChild();
  scroll_disasm_ = false;
  ImGui::End();
}

void App::registers_window() {
  ImGui::Begin("Registers");
  if (!snap_.have_regs) {
    ImGui::TextDisabled("No process at this moment.");
    ImGui::End();
    return;
  }
  const user_regs_struct& r = snap_.regs;
  const user_regs_struct& o = snap_.prev_regs;
  struct Row {
    const char* name;
    unsigned long long now, before;
  };
  const Row rows[] = {{"rax", r.rax, o.rax}, {"rbx", r.rbx, o.rbx}, {"rcx", r.rcx, o.rcx}, {"rdx", r.rdx, o.rdx},
                      {"rsi", r.rsi, o.rsi}, {"rdi", r.rdi, o.rdi}, {"rbp", r.rbp, o.rbp}, {"rsp", r.rsp, o.rsp},
                      {"r8", r.r8, o.r8},    {"r9", r.r9, o.r9},    {"r10", r.r10, o.r10}, {"r11", r.r11, o.r11},
                      {"r12", r.r12, o.r12}, {"r13", r.r13, o.r13}, {"r14", r.r14, o.r14}, {"r15", r.r15, o.r15},
                      {"rip", r.rip, o.rip}};
  ImGui::PushFont(fonts_.mono, 14.0f);
  if (ImGui::BeginTable("regs", 2, ImGuiTableFlags_SizingFixedFit | ImGuiTableFlags_RowBg)) {
    for (const Row& row : rows) {
      ImGui::TableNextRow();
      ImGui::TableSetColumnIndex(0);
      ImGui::TextColored(pal::v4(pal::kMuted), "%s", row.name);
      ImGui::TableSetColumnIndex(1);
      bool changed = snap_.have_prev && row.now != row.before;
      ImGui::TextColored(pal::v4(changed ? pal::kAmber : pal::kText), "%016llx", row.now);
      if (ImGui::IsItemHovered()) ImGui::SetTooltip("%lld\n%s", static_cast<long long>(row.now), eng_.debug().symbolize(row.now).c_str());
    }
    ImGui::TableNextRow();
    ImGui::TableSetColumnIndex(0);
    ImGui::TextColored(pal::v4(pal::kMuted), "flags");
    ImGui::TableSetColumnIndex(1);
    unsigned long long fl = r.eflags;
    ImGui::Text("%s %s %s %s %s", (fl & 1) ? "CF" : "cf", (fl & 0x40) ? "ZF" : "zf", (fl & 0x80) ? "SF" : "sf",
                (fl & 0x800) ? "OF" : "of", (fl & 4) ? "PF" : "pf");
    ImGui::EndTable();
  }
  ImGui::PopFont();
  ImGui::End();
}

void App::variables_window() {
  ImGui::Begin("Variables");
  auto table = [&](const char* id, const std::vector<VarValue>& vars) {
    if (vars.empty()) {
      ImGui::TextDisabled("Nothing here. (Variables need a program built with -g.)");
      return;
    }
    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable |
                         ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
    if (!ImGui::BeginTable(id, 4, tf)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("name", ImGuiTableColumnFlags_WidthStretch, 1.0f);
    ImGui::TableSetupColumn("value", ImGuiTableColumnFlags_WidthStretch, 1.3f);
    ImGui::TableSetupColumn("type", ImGuiTableColumnFlags_WidthStretch, 0.9f);
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 205);
    ImGui::TableHeadersRow();
    for (size_t i = 0; i < vars.size(); ++i) {
      const VarValue& v = vars[i];
      ImGui::TableNextRow();
      ImGui::PushID(static_cast<int>(i));
      ImGui::TableSetColumnIndex(0);
      ImGui::TextUnformatted(v.info.name.c_str());
      if (v.info.param) {
        ImGui::SameLine();
        ImGui::TextDisabled("param");
      }
      ImGui::TableSetColumnIndex(1);
      ImGui::PushFont(fonts_.mono, 14.0f);
      ImGui::TextColored(pal::v4(v.readable ? pal::kText : pal::kFaint), "%s", v.value.c_str());
      ImGui::PopFont();
      ImGui::TableSetColumnIndex(2);
      ImGui::TextDisabled("%s", v.info.type.c_str());
      ImGui::TableSetColumnIndex(3);
      int sz = v.info.size;
      bool watchable = v.addr && (sz == 1 || sz == 2 || sz == 4 || sz == 8) && v.addr % static_cast<uint64_t>(sz) == 0;
      bool watching = false;
      for (const auto& w : snap_.watches) {
        if (w.first == v.addr) watching = true;
      }
      ImGui::BeginDisabled(!watchable || snap_.busy || !snap_.can_reverse);
      ImGui::PushStyleColor(ImGuiCol_Button, pal::v4(IM_COL32(245, 165, 36, 40)));
      ImGui::PushStyleColor(ImGuiCol_ButtonHovered, pal::v4(IM_COL32(245, 165, 36, 80)));
      if (ImGui::SmallButton("who wrote it?")) {
        eng_.post({Cmd::kWhoWrote, v.addr, sz, v.info.name, static_cast<int>(v.info.kind)});
      }
      ImGui::PopStyleColor(2);
      ImGui::EndDisabled();
      if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
        ImGui::SetTooltip(watchable ? "Run backwards to the last instruction that wrote %s" : "Only 1, 2, 4 or 8 byte values can be watched",
                          v.info.name.c_str());
      }
      ImGui::SameLine();
      ImGui::BeginDisabled(!watchable);
      if (ImGui::SmallButton(watching ? "unwatch" : "watch")) post(Cmd::kToggleWatch, v.addr, sz, v.info.name);
      ImGui::EndDisabled();
      ImGui::PopID();
    }
    ImGui::EndTable();
  };
  if (ImGui::BeginTabBar("##vars")) {
    if (ImGui::BeginTabItem("Locals")) {
      table("locals", snap_.locals);
      ImGui::EndTabItem();
    }
    if (ImGui::BeginTabItem("Globals")) {
      table("globals", snap_.globals);
      ImGui::EndTabItem();
    }
    ImGui::EndTabBar();
  }
  ImGui::End();
}

void App::stack_window() {
  ImGui::Begin("Call stack");
  if (snap_.frames.empty()) ImGui::TextDisabled("No frames.");
  for (size_t i = 0; i < snap_.frames.size(); ++i) {
    const Frame& f = snap_.frames[i];
    std::string label = td::strprintf("#%zu  %s", i, f.function.empty() ? "??" : f.function.c_str());
    ImGui::PushID(static_cast<int>(i));
    if (ImGui::Selectable(label.c_str(), static_cast<int>(i) == snap_.selected_frame)) post(Cmd::kSelectFrame, i);
    ImGui::PopID();
    if (f.has_loc) {
      ImGui::SameLine();
      ImGui::TextDisabled("%s:%d", base_name(f.loc.file).c_str(), f.loc.line);
    }
  }
  ImGui::End();
}

void App::memory_window() {
  ImGui::Begin("Memory");
  ImGui::SetNextItemWidth(220);
  if (ImGui::InputTextWithHint("##addr", "address (hex)", mem_input_, sizeof mem_input_,
                               ImGuiInputTextFlags_CharsHexadecimal | ImGuiInputTextFlags_EnterReturnsTrue)) {
    post(Cmd::kMemoryView, strtoull(mem_input_, nullptr, 16));
  }
  ImGui::SameLine();
  if (ImGui::Button("Go")) post(Cmd::kMemoryView, strtoull(mem_input_, nullptr, 16));
  ImGui::SameLine();
  if (ImGui::Button("Stack")) {
    mem_input_[0] = 0;
    post(Cmd::kMemoryView, 0);
  }
  ImGui::Separator();
  ImGui::PushFont(fonts_.mono, 14.0f);
  if (snap_.mem.empty()) ImGui::TextDisabled("unreadable");
  for (size_t row = 0; row < snap_.mem.size(); row += 16) {
    std::string hex, ascii;
    for (size_t j = 0; j < 16 && row + j < snap_.mem.size(); ++j) {
      uint8_t b = snap_.mem[row + j];
      hex += td::strprintf("%02x ", b);
      if (j == 7) hex += ' ';
      ascii += (b >= 32 && b < 127) ? static_cast<char>(b) : '.';
    }
    ImGui::TextColored(pal::v4(pal::kFaint), "%012llx", static_cast<unsigned long long>(snap_.mem_addr + row));
    ImGui::SameLine(0, 14);
    ImGui::TextUnformatted(hex.c_str());
    ImGui::SameLine(0, 10);
    ImGui::TextColored(pal::v4(pal::kMuted), "%s", ascii.c_str());
  }
  ImGui::PopFont();
  ImGui::End();
}

void App::output_window() {
  ImGui::Begin("Output");
  ImGui::TextDisabled("What the program printed up to this moment");
  ImGui::Separator();
  ImGui::BeginChild("##out");
  ImGui::PushFont(fonts_.mono, 14.0f);
  ImGui::TextUnformatted(snap_.output.c_str());
  if (frames_after_change_ > 0) ImGui::SetScrollHereY(1.0f);
  ImGui::PopFont();
  ImGui::EndChild();
  ImGui::End();
}

void App::set_script(const std::vector<std::string>& cmds) {
  script_ = cmds;
  script_pos_ = 0;
  scripted_ = true;
}

bool App::script_done() const { return scripted_ && script_pos_ >= script_.size() && script_settle_ >= 20; }

void App::step_script() {
  if (!scripted_ || !snap_.ready) return;
  if (serial_ < script_wait_serial_ || snap_.busy) return;  // the last command has not finished
  if (script_pos_ >= script_.size()) {
    ++script_settle_;
    return;
  }
  std::string c = script_[script_pos_++];
  std::string arg;
  size_t eq = c.find('=');
  if (eq != std::string::npos) {
    arg = c.substr(eq + 1);
    c = c.substr(0, eq);
  }
  Command cmd;
  if (c == "cont") cmd.cmd = Cmd::kCont;
  else if (c == "rcont") cmd.cmd = Cmd::kReverseCont;
  else if (c == "step") cmd.cmd = Cmd::kStep;
  else if (c == "rstep") cmd.cmd = Cmd::kReverseStep;
  else if (c == "next") cmd.cmd = Cmd::kNextLine;
  else if (c == "prev") cmd.cmd = Cmd::kPrevLine;
  else if (c == "end") cmd.cmd = Cmd::kToEnd;
  else if (c == "restart") cmd.cmd = Cmd::kRestart;
  else if (c == "event") {
    cmd.cmd = Cmd::kRunToEvent;
    cmd.a = strtoull(arg.c_str(), nullptr, 10);
  } else if (c == "frame") {
    cmd.cmd = Cmd::kSelectFrame;
    cmd.a = strtoull(arg.c_str(), nullptr, 10);
  } else if (c == "bp") {
    cmd.cmd = Cmd::kToggleBreakpoint;
    cmd.a = eng_.debug().breakpoint_address(arg);
    if (!cmd.a) cmd.a = strtoull(arg.c_str(), nullptr, 16);
  } else if (c == "who" || c == "watch") {
    cmd.cmd = c == "who" ? Cmd::kWhoWrote : Cmd::kToggleWatch;
    for (const auto* list : {&snap_.locals, &snap_.globals}) {
      for (const VarValue& v : *list) {
        if (v.info.name == arg && cmd.a == 0) {
          cmd.a = v.addr;
          cmd.b = v.info.size;
          cmd.label = v.info.name;
          cmd.var_kind = static_cast<int>(v.info.kind);
        }
      }
    }
    for (const VarInfo& v : eng_.debug().globals()) {  // also after the end, when no frame exists
      if (v.name == arg && cmd.a == 0) {
        cmd.a = v.addr;
        cmd.b = v.size;
        cmd.label = v.name;
        cmd.var_kind = static_cast<int>(v.kind);
      }
    }
    if (!cmd.a) return;
  } else {
    return;
  }
  eng_.post(cmd);
  script_wait_serial_ = serial_ + 2;  // every command publishes "busy" and then its result
}

void App::frame() {
  refresh();
  step_script();
  shortcuts();
  toolbar();
  status_bar();
  ImGuiID dock = ImGui::DockSpaceOverViewport(0, ImGui::GetMainViewport());
  if (!layout_done_) {
    dock_layout(dock);
    layout_done_ = true;
  }
  if (!snap_.ready) {
    ImGui::Begin("Timeline");
    if (!snap_.error.empty()) {
      ImGui::TextColored(pal::v4(pal::kRed), "Cannot open the recording: %s", snap_.error.c_str());
    } else {
      ImGui::TextDisabled("Opening %s ...", eng_.trace_dir().c_str());
    }
    ImGui::End();
    return;
  }
  timeline_window();
  source_window();
  disasm_window();
  registers_window();
  stack_window();
  events_window();
  output_window();
  memory_window();
  variables_window();
}

}  // namespace studio
