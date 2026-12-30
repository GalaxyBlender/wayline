$ErrorActionPreference = 'Stop'
if (-not $env:WLBOX_NATIVE_LIB_DIR) {
    throw 'Set WLBOX_NATIVE_LIB_DIR to the directory containing wlbox.dll and its import library.'
}
$env:WLBOX_NATIVE_LIB_DIR = (Resolve-Path -LiteralPath $env:WLBOX_NATIVE_LIB_DIR).Path
if (-not (Test-Path -LiteralPath (Join-Path $env:WLBOX_NATIVE_LIB_DIR 'wlbox.dll') -PathType Leaf)) {
    throw 'wlbox.dll is missing from WLBOX_NATIVE_LIB_DIR.'
}

Push-Location (Join-Path $PSScriptRoot '..')
try {
    $out = Join-Path $PWD '.local/release/windows'
    python packaging/desktop.py --out $out
    if ($LASTEXITCODE -ne 0) { throw "Packaging failed with exit code $LASTEXITCODE." }
    Get-Item -LiteralPath (Join-Path $out 'WayLine-setup.exe')
} finally {
    Pop-Location
}
