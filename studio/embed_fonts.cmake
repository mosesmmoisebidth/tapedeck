# Turns font files into C arrays: td_font_<Name> and td_font_<Name>_size.
# Usage: cmake -DOUT=file.cpp -DDIR=fonts -DNAMES="A;B" -P embed_fonts.cmake
string(REPLACE "," ";" NAMES "${NAMES}")
file(WRITE ${OUT} "// Generated from studio/fonts by embed_fonts.cmake. Do not edit.\n#include <cstddef>\n")
foreach(name ${NAMES})
  file(READ ${DIR}/${name}.ttf hex HEX)
  string(LENGTH "${hex}" hexlen)
  math(EXPR size "${hexlen} / 2")
  string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," bytes "${hex}")
  string(REPLACE "-" "_" cname "${name}")
  file(APPEND ${OUT} "extern const unsigned char td_font_${cname}[] = {${bytes}};\n")
  file(APPEND ${OUT} "extern const std::size_t td_font_${cname}_size = ${size};\n")
endforeach()
