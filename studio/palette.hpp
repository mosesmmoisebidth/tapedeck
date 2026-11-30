// tapedeck studio: colours. Dark charcoal panels with an amber accent, like
// the level meter on a tape deck.
#pragma once

#include <imgui.h>

namespace studio::pal {

inline constexpr ImU32 kBg = IM_COL32(17, 19, 24, 255);
inline constexpr ImU32 kPanel = IM_COL32(23, 26, 33, 255);
inline constexpr ImU32 kRaised = IM_COL32(31, 35, 44, 255);
inline constexpr ImU32 kLine = IM_COL32(44, 49, 60, 255);
inline constexpr ImU32 kText = IM_COL32(220, 225, 234, 255);
inline constexpr ImU32 kMuted = IM_COL32(125, 133, 148, 255);
inline constexpr ImU32 kFaint = IM_COL32(78, 85, 99, 255);

inline constexpr ImU32 kAmber = IM_COL32(245, 165, 36, 255);
inline constexpr ImU32 kAmberSoft = IM_COL32(245, 165, 36, 38);
inline constexpr ImU32 kAmberMid = IM_COL32(245, 165, 36, 90);
inline constexpr ImU32 kBlue = IM_COL32(90, 169, 255, 255);
inline constexpr ImU32 kBlueSoft = IM_COL32(90, 169, 255, 40);
inline constexpr ImU32 kPurple = IM_COL32(180, 140, 255, 255);
inline constexpr ImU32 kGreen = IM_COL32(76, 195, 138, 255);
inline constexpr ImU32 kRed = IM_COL32(255, 107, 107, 255);
inline constexpr ImU32 kTeal = IM_COL32(60, 201, 201, 255);
inline constexpr ImU32 kOrange = IM_COL32(247, 140, 108, 255);

// Syntax colours.
inline constexpr ImU32 kKeyword = IM_COL32(199, 146, 234, 255);
inline constexpr ImU32 kType = IM_COL32(130, 170, 255, 255);
inline constexpr ImU32 kNumber = IM_COL32(247, 140, 108, 255);
inline constexpr ImU32 kString = IM_COL32(195, 232, 141, 255);
inline constexpr ImU32 kComment = IM_COL32(92, 103, 115, 255);
inline constexpr ImU32 kPreproc = IM_COL32(137, 221, 255, 255);

inline ImVec4 v4(ImU32 c) { return ImGui::ColorConvertU32ToFloat4(c); }

}  // namespace studio::pal
