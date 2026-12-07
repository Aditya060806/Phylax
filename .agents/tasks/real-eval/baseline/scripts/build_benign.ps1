# Cross-compile the benign demo programs for every target chip with zig cc.
# Output: samples/benign_bin/<program>-<arch>.elf  (static, stripped=false)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$py = Join-Path $root ".venv\Scripts\python.exe"
$src = Join-Path $root "samples\benign_src"
$out = Join-Path $root "samples\benign_bin"
New-Item -ItemType Directory -Force $out | Out-Null

$targets = [ordered]@{
  "arm"     = "arm-linux-musleabi"
  "mips"    = "mips-linux-musleabi"
  "mipsel"  = "mipsel-linux-musleabi"
  "ppc"     = "powerpc-linux-musleabi"
  "x86"     = "x86-linux-musl"
  "x86_64"  = "x86_64-linux-musl"
  "aarch64" = "aarch64-linux-musl"
}

foreach ($c in Get-ChildItem $src -Filter *.c) {
  foreach ($arch in $targets.Keys) {
    $dst = Join-Path $out ("{0}-{1}.elf" -f $c.BaseName, $arch)
    & $py -m ziglang cc -target $targets[$arch] -O2 -static -fno-pie -o $dst $c.FullName
    if ($LASTEXITCODE -ne 0) { Write-Warning "failed: $($c.Name) for $arch" } else { Write-Host "built $dst" }
  }
}
