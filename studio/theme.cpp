// tapedeck studio: the Dear ImGui style.
#include <imgui.h>

#include "app.hpp"
#include "palette.hpp"

namespace studio {

void apply_theme() {
  using namespace pal;
  ImGuiStyle& s = ImGui::GetStyle();
  s.WindowPadding = ImVec2(10, 8);
  s.FramePadding = ImVec2(8, 5);
  s.CellPadding = ImVec2(8, 3);
  s.ItemSpacing = ImVec2(8, 6);
  s.ItemInnerSpacing = ImVec2(6, 4);
  s.IndentSpacing = 16;
  s.ScrollbarSize = 11;
  s.GrabMinSize = 10;
  s.WindowBorderSize = 1;
  s.ChildBorderSize = 0;
  s.PopupBorderSize = 1;
  s.FrameBorderSize = 0;
  s.TabBorderSize = 0;
  s.WindowRounding = 6;
  s.ChildRounding = 6;
  s.FrameRounding = 5;
  s.PopupRounding = 6;
  s.ScrollbarRounding = 8;
  s.GrabRounding = 5;
  s.TabRounding = 5;
  s.WindowTitleAlign = ImVec2(0.0f, 0.5f);
  s.DockingSeparatorSize = 3;
  s.SeparatorTextBorderSize = 1;

  ImVec4* c = s.Colors;
  c[ImGuiCol_Text] = v4(kText);
  c[ImGuiCol_TextDisabled] = v4(kFaint);
  c[ImGuiCol_WindowBg] = v4(kPanel);
  c[ImGuiCol_ChildBg] = ImVec4(0, 0, 0, 0);
  c[ImGuiCol_PopupBg] = v4(kRaised);
  c[ImGuiCol_Border] = v4(kLine);
  c[ImGuiCol_BorderShadow] = ImVec4(0, 0, 0, 0);
  c[ImGuiCol_FrameBg] = v4(IM_COL32(32, 36, 45, 255));
  c[ImGuiCol_FrameBgHovered] = v4(IM_COL32(40, 45, 56, 255));
  c[ImGuiCol_FrameBgActive] = v4(IM_COL32(48, 54, 66, 255));
  c[ImGuiCol_TitleBg] = v4(kBg);
  c[ImGuiCol_TitleBgActive] = v4(kBg);
  c[ImGuiCol_TitleBgCollapsed] = v4(kBg);
  c[ImGuiCol_MenuBarBg] = v4(kBg);
  c[ImGuiCol_ScrollbarBg] = ImVec4(0, 0, 0, 0);
  c[ImGuiCol_ScrollbarGrab] = v4(IM_COL32(52, 58, 70, 255));
  c[ImGuiCol_ScrollbarGrabHovered] = v4(IM_COL32(66, 73, 88, 255));
  c[ImGuiCol_ScrollbarGrabActive] = v4(IM_COL32(80, 88, 105, 255));
  c[ImGuiCol_CheckMark] = v4(kAmber);
  c[ImGuiCol_SliderGrab] = v4(kAmber);
  c[ImGuiCol_SliderGrabActive] = v4(kAmber);
  c[ImGuiCol_Button] = v4(IM_COL32(36, 41, 51, 255));
  c[ImGuiCol_ButtonHovered] = v4(IM_COL32(48, 54, 67, 255));
  c[ImGuiCol_ButtonActive] = v4(IM_COL32(62, 69, 85, 255));
  c[ImGuiCol_Header] = v4(IM_COL32(245, 165, 36, 34));
  c[ImGuiCol_HeaderHovered] = v4(IM_COL32(255, 255, 255, 14));
  c[ImGuiCol_HeaderActive] = v4(IM_COL32(245, 165, 36, 60));
  c[ImGuiCol_Separator] = v4(kLine);
  c[ImGuiCol_SeparatorHovered] = v4(kAmberMid);
  c[ImGuiCol_SeparatorActive] = v4(kAmber);
  c[ImGuiCol_ResizeGrip] = ImVec4(0, 0, 0, 0);
  c[ImGuiCol_ResizeGripHovered] = v4(kAmberMid);
  c[ImGuiCol_ResizeGripActive] = v4(kAmber);
  c[ImGuiCol_InputTextCursor] = v4(kAmber);
  c[ImGuiCol_Tab] = v4(kBg);
  c[ImGuiCol_TabHovered] = v4(kRaised);
  c[ImGuiCol_TabSelected] = v4(kPanel);
  c[ImGuiCol_TabSelectedOverline] = v4(kAmber);
  c[ImGuiCol_TabDimmed] = v4(kBg);
  c[ImGuiCol_TabDimmedSelected] = v4(kPanel);
  c[ImGuiCol_TabDimmedSelectedOverline] = v4(kFaint);
  c[ImGuiCol_DockingPreview] = v4(kAmberMid);
  c[ImGuiCol_DockingEmptyBg] = v4(kBg);
  c[ImGuiCol_PlotHistogram] = v4(kAmber);
  c[ImGuiCol_TableHeaderBg] = v4(kBg);
  c[ImGuiCol_TableBorderStrong] = v4(kLine);
  c[ImGuiCol_TableBorderLight] = v4(IM_COL32(36, 40, 50, 255));
  c[ImGuiCol_TableRowBg] = ImVec4(0, 0, 0, 0);
  c[ImGuiCol_TableRowBgAlt] = v4(IM_COL32(255, 255, 255, 6));
  c[ImGuiCol_TextLink] = v4(kBlue);
  c[ImGuiCol_TextSelectedBg] = v4(IM_COL32(245, 165, 36, 70));
  c[ImGuiCol_NavCursor] = v4(kAmber);
  c[ImGuiCol_ModalWindowDimBg] = ImVec4(0, 0, 0, 0.5f);
}

}  // namespace studio
