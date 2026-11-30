// tapedeck for Windows: runs tapedeck inside WSL 2.
//
// tapedeck records and replays Linux x86-64 programs. It is built on Linux
// kernel features (ptrace, seccomp filters, the perf branch counter, rdtsc
// trapping) that Windows does not have, so on Windows it runs inside WSL 2,
// which is a real Linux kernel. This launcher makes that transparent:
//
//   tapedeck install [FILE]   install the Linux build shipped next to this
//                             .exe (or FILE) into the WSL distribution, under
//                             ~/.local
//   tapedeck <command> ...    run `tapedeck <command> ...` inside WSL, in the
//                             current directory; arguments that are Windows
//                             paths (C:\...) become WSL paths (/mnt/c/...)
//
// TAPEDECK_WSL_DISTRO picks a distribution other than the default one.
// `tapedeck studio` opens its window on the Windows desktop through WSLg.
//
// Build: x86_64-w64-mingw32-g++ -O2 -std=c++17 -municode -static -s
//          -DTAPEDECK_VERSION_NUMBER=0.4.0 tapedeck_win.cpp -o tapedeck.exe
//    or: cl /O2 /EHsc /std:c++17 tapedeck_win.cpp /Fe:tapedeck.exe   (see CMakeLists.txt)
#ifndef UNICODE
#define UNICODE
#endif
#include <windows.h>

#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

// -DTAPEDECK_VERSION_NUMBER=0.4.0 (unquoted, so no shell can eat the quotes).
#define TD_STR2(x) #x
#define TD_STR(x) TD_STR2(x)
#ifdef TAPEDECK_VERSION_NUMBER
#define TAPEDECK_VERSION TD_STR(TAPEDECK_VERSION_NUMBER)
#else
#define TAPEDECK_VERSION "dev"
#endif

namespace {

// Quotes one argument so CommandLineToArgvW (and the C runtime) read it back
// exactly: backslashes are literal except before a double quote.
void append_quoted(std::wstring& cmd, const std::wstring& arg) {
  if (!cmd.empty()) cmd += L' ';
  if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
    cmd += arg;
    return;
  }
  cmd += L'"';
  for (size_t i = 0;; ++i) {
    size_t backslashes = 0;
    while (i < arg.size() && arg[i] == L'\\') {
      ++i;
      ++backslashes;
    }
    if (i == arg.size()) {
      cmd.append(backslashes * 2, L'\\');  // they precede the closing quote
      break;
    }
    if (arg[i] == L'"') {
      cmd.append(backslashes * 2 + 1, L'\\');
      cmd += L'"';
    } else {
      cmd.append(backslashes, L'\\');
      cmd += arg[i];
    }
  }
  cmd += L'"';
}

std::wstring wsl_exe() {
  wchar_t dir[MAX_PATH];
  UINT n = GetSystemDirectoryW(dir, MAX_PATH);
  if (n == 0 || n >= MAX_PATH) return L"wsl.exe";
  return std::wstring(dir) + L"\\wsl.exe";
}

bool file_exists(const std::wstring& p) {
  DWORD a = GetFileAttributesW(p.c_str());
  return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// Runs wsl.exe with `args` (after the distribution choice) and returns its
// exit code, which is the Linux program's. -1 if wsl.exe could not start.
int run_wsl(const std::vector<std::wstring>& args) {
  std::wstring exe = wsl_exe();
  std::vector<std::wstring> all;
  wchar_t distro[256];
  DWORD dn = GetEnvironmentVariableW(L"TAPEDECK_WSL_DISTRO", distro, 256);
  if (dn > 0 && dn < 256) {
    all.push_back(L"-d");
    all.push_back(distro);
  }
  all.insert(all.end(), args.begin(), args.end());
  std::wstring cmd;
  append_quoted(cmd, exe);
  for (const std::wstring& a : all) append_quoted(cmd, a);

  STARTUPINFOW si{};
  si.cb = sizeof si;
  PROCESS_INFORMATION pi{};
  std::vector<wchar_t> buf(cmd.begin(), cmd.end());
  buf.push_back(L'\0');
  if (!CreateProcessW(exe.c_str(), buf.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi)) return -1;
  WaitForSingleObject(pi.hProcess, INFINITE);
  DWORD code = 1;
  GetExitCodeProcess(pi.hProcess, &code);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return static_cast<int>(code);
}

void no_wsl() {
  fwprintf(stderr,
           L"tapedeck: WSL 2 is not available.\n\n"
           L"tapedeck records and replays Linux programs, so on Windows it runs inside WSL 2\n"
           L"(a real Linux kernel that comes with Windows 10 and 11). To set it up, in an\n"
           L"administrator PowerShell:\n\n"
           L"    wsl --install\n\n"
           L"then restart, and run:  tapedeck install\n");
}

// The Linux build shipped next to this .exe: tapedeck-*-x86_64-linux.tar.gz.
std::wstring bundled_tarball() {
  wchar_t self[MAX_PATH];
  DWORD n = GetModuleFileNameW(nullptr, self, MAX_PATH);
  if (n == 0 || n >= MAX_PATH) return L"";
  std::wstring dir(self, n);
  dir = dir.substr(0, dir.find_last_of(L"\\/") + 1);
  WIN32_FIND_DATAW fd;
  HANDLE h = FindFirstFileW((dir + L"tapedeck-*-x86_64-linux.tar.gz").c_str(), &fd);
  if (h == INVALID_HANDLE_VALUE) return L"";
  FindClose(h);
  return dir + fd.cFileName;
}

// Installs the Linux build into ~/.local in WSL (bin, lib/tapedeck, docs).
const wchar_t kInstallScript[] =
    L"set -e\n"
    L"f=$(wslpath -a \"$1\")\n"
    L"t=$(mktemp -d)\n"
    L"tar -xzf \"$f\" -C \"$t\"\n"
    L"d=$(ls -d \"$t\"/tapedeck-*)\n"
    L"mkdir -p \"$HOME/.local/bin\" \"$HOME/.local/lib/tapedeck\" \"$HOME/.local/share/doc/tapedeck\"\n"
    L"cp \"$d\"/bin/* \"$HOME/.local/bin/\"\n"
    L"if [ -d \"$d/lib/tapedeck\" ]; then cp \"$d\"/lib/tapedeck/* \"$HOME/.local/lib/tapedeck/\"; fi\n"
    L"for x in README.md LICENSE docs examples licenses; do\n"
    L"  if [ -e \"$d/$x\" ]; then cp -R \"$d/$x\" \"$HOME/.local/share/doc/tapedeck/\"; fi\n"
    L"done\n"
    L"rm -rf \"$t\"\n"
    L"echo \"installed $(basename \"$d\") into $HOME/.local inside WSL\"\n"
    L"echo\n"
    L"\"$HOME/.local/bin/tapedeck\" envcheck || true\n";

// Runs ~/.local/bin/tapedeck with the arguments, turning Windows paths into
// WSL paths first.
const wchar_t kForwardScript[] =
    L"t=\"$HOME/.local/bin/tapedeck\"\n"
    L"if [ ! -x \"$t\" ]; then\n"
    L"  echo \"tapedeck is not installed inside WSL yet: run 'tapedeck install' first\" >&2\n"
    L"  exit 127\n"
    L"fi\n"
    L"n=$#; i=0\n"
    L"while [ \"$i\" -lt \"$n\" ]; do\n"
    L"  a=$1; shift\n"
    L"  case $a in [A-Za-z]:[\\\\/]*) a=$(wslpath -a \"$a\") ;; esac\n"
    L"  set -- \"$@\" \"$a\"\n"
    L"  i=$((i + 1))\n"
    L"done\n"
    L"exec \"$t\" \"$@\"\n";

int install(const std::vector<std::wstring>& rest) {
  std::wstring tarball = rest.empty() ? bundled_tarball() : rest[0];
  if (tarball.empty() || !file_exists(tarball)) {
    fwprintf(stderr,
             L"tapedeck install: no Linux build found. Put tapedeck-<version>-x86_64-linux.tar.gz\n"
             L"next to tapedeck.exe, or name it: tapedeck install C:\\path\\to\\it.tar.gz\n");
    return 2;
  }
  wchar_t full[MAX_PATH];
  if (GetFullPathNameW(tarball.c_str(), MAX_PATH, full, nullptr)) tarball = full;
  int rc = run_wsl({L"-e", L"sh", L"-c", kInstallScript, L"sh", tarball});
  if (rc == -1) {
    no_wsl();
    return 1;
  }
  if (rc == 0) {
    wprintf(L"\nDone. From PowerShell or cmd, for example:\n"
            L"    tapedeck record -- ls -la /usr/bin\n"
            L"    tapedeck replay\n"
            L"    tapedeck studio\n");
  }
  return rc;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  std::vector<std::wstring> args(argv + 1, argv + argc);
  if (!args.empty() && args[0] == L"install") return install({args.begin() + 1, args.end()});
  if (!args.empty() && (args[0] == L"--windows-version")) {
    wprintf(L"tapedeck for Windows %hs (runs tapedeck inside WSL 2)\n", TAPEDECK_VERSION);
    return 0;
  }
  wchar_t cwd[MAX_PATH];
  std::vector<std::wstring> wsl_args;
  if (GetCurrentDirectoryW(MAX_PATH, cwd)) {
    wsl_args.push_back(L"--cd");
    wsl_args.push_back(cwd);
  }
  wsl_args.insert(wsl_args.end(), {L"-e", L"sh", L"-c", kForwardScript, L"tapedeck"});
  wsl_args.insert(wsl_args.end(), args.begin(), args.end());
  int rc = run_wsl(wsl_args);
  if (rc == -1) {
    no_wsl();
    return 1;
  }
  return rc;
}
