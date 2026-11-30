# Builds the Windows release: tapedeck-<version>-windows-x64.zip, holding the
# launcher tapedeck.exe (runs tapedeck inside WSL 2), the Linux build it
# installs there, a README and the license.
#
#   tools\package_windows.ps1 -LinuxTarball path\to\tapedeck-<version>-x86_64-linux.tar.gz [-OutDir dir]
#
# Builds with MinGW g++ if it is on PATH, else with CMake (Visual Studio).
param(
  [Parameter(Mandatory = $true)][string]$LinuxTarball,
  [string]$OutDir = "$PWD\tapedeck-release-windows"
)
$ErrorActionPreference = "Stop"
$src = Split-Path -Parent $PSScriptRoot
$line = Select-String -Path "$src\CMakeLists.txt" -Pattern '^  VERSION ([0-9.]+)$' | Select-Object -First 1
$version = $line.Matches[0].Groups[1].Value
$name = "tapedeck-$version-windows-x64"
$stage = Join-Path $OutDir $name
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force $stage | Out-Null

$gxx = (Get-Command x86_64-w64-mingw32-g++ -ErrorAction SilentlyContinue).Source
if ($gxx) {
  & $gxx -O2 -std=c++17 -municode -static -s -Wall -Wextra "-DTAPEDECK_VERSION_NUMBER=$version" `
    "$src\windows\tapedeck_win.cpp" -o "$stage\tapedeck.exe"
  if ($LASTEXITCODE -ne 0) { throw "g++ failed" }
} else {
  $build = Join-Path $OutDir "build"
  cmake -S "$src\windows" -B $build | Out-Null
  cmake --build $build --config Release | Out-Null
  Copy-Item "$build\Release\tapedeck.exe" "$stage\tapedeck.exe"
}
Copy-Item $LinuxTarball $stage
Copy-Item "$src\windows\README.txt" "$stage\README.txt"
Copy-Item "$src\LICENSE" "$stage\LICENSE.txt"

$zip = Join-Path $OutDir "$name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path "$stage\*" -DestinationPath $zip
$hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
"$hash  $name.zip"
Get-ChildItem $stage | Select-Object Name, Length
$zip
