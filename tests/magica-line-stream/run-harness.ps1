#!/usr/bin/env pwsh
# Regenerate extracted.inc from the PRODUCTION source, then build+run both the
# fixed harness and a negative control that reverts the two Oracle-found defects.
#   usage: pwsh -File run-harness.ps1
$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
$src  = Join-Path $here "..\..\src\magica.c" | Resolve-Path
$tmp  = Join-Path ([IO.Path]::GetTempPath()) ("magica-harness-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$env:HARNESS_TMP = $tmp

$lines = Get-Content $src -Encoding UTF8
# struct magica_line_stream .. closing brace of magica_parse_kallsym_line
$start = ($lines | Select-String -Pattern '^struct magica_line_stream \{' | Select-Object -First 1).LineNumber
$endMarker = ($lines | Select-String -Pattern '^static int magica_for_each_kernel_symbols' | Select-Object -First 1).LineNumber
if (-not $start -or -not $endMarker) { throw "cannot locate the function range in $src" }
# walk back from for_each to that function's own closing brace
$end = $endMarker - 2
while ($end -gt $start -and $lines[$end] -notmatch '^\}') { $end-- }
$body = $lines[($start-1)..$end] -join "`n"
# self-check: the extracted slice must be an exact substring of production source
$srcText = ($lines -join "`n")
if (-not $srcText.Contains($body)) { throw "extracted slice is not verbatim production source" }
$body | Set-Content (Join-Path $tmp "extracted.inc") -Encoding UTF8

# negative control: undo the deferred compaction + consumed assignment
$bug = $body -replace '(?s)if \(r->consumed > 0\) \{\s*\r?\n\s*memmove\(r->buf, r->buf \+ r->consumed, r->len - r->consumed\);', 'if (0) {'
$bug = $bug -replace 'r->consumed = n \+ 1;.*', 'r->consumed = 0;'
$bug | Set-Content (Join-Path $tmp "extracted_bug.inc") -Encoding UTF8

Copy-Item (Join-Path $here "harness.c") (Join-Path $tmp "harness.c")
(Get-Content (Join-Path $tmp "harness.c") -Raw) -replace 'extracted\.inc','extracted_bug.inc' |
  Set-Content (Join-Path $tmp "harness_bug.c")
Copy-Item (Join-Path $tmp "extracted.inc") (Join-Path $here "extracted.inc") -Force

# Locate a host C compiler instead of hardcoding one machine's install path.
$gcc = $env:CC
if (-not $gcc) {
  foreach ($cand in @(
      "gcc",
      "F:\Program Files\mingw64\bin\gcc.exe",
      "C:\mingw64\bin\gcc.exe",
      "C:\msys64\mingw64\bin\gcc.exe"
  )) {
    $cmd = Get-Command $cand -ErrorAction SilentlyContinue
    if ($cmd) { $gcc = $cmd.Source; break }
    if (Test-Path $cand) { $gcc = $cand; break }
  }
}
if (-not $gcc) {
  Write-Host "SKIP: no host C compiler found. Set CC to a gcc/clang path to run this harness."
  exit 0
}
$rc = 0
Push-Location $tmp
try {
  & $gcc -O1 -w -o harness_bug.exe harness_bug.c
  & $gcc -O1 -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -o harness.exe harness.c
  Write-Host "==== POSITIVE (production source) ===="
  & ".\harness.exe"; $pos = $LASTEXITCODE
  Write-Host "==== NEGATIVE CONTROL (defects reverted; expected to FAIL) ===="
  & ".\harness_bug.exe" | Out-Host; $neg = $LASTEXITCODE
  Write-Host "positive_exit=$pos (expect 0)  negative_exit=$neg (expect non-zero)"
  if ($pos -ne 0) { $rc = 1 }
  if ($neg -eq 0) { Write-Host "WARN: negative control passed - the harness is not sensitive"; $rc = 1 }
} finally { Pop-Location }
exit $rc
