# Load the protocol catalog, orchestration and locally installed native clients.
param([switch]$ClientPathsOnly)
$ErrorActionPreference = 'Stop'
$scriptDir = $PSScriptRoot
$gui = Get-Process -Name v2rayN -ErrorAction SilentlyContinue | Select-Object -First 1
$binary = $env:HYSTERIA2_BIN
if (-not $binary) {
    $entry = Get-Command hysteria2 -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($entry) { $binary = $entry.Source }
}
if (-not $binary) {
    if ($gui -and $gui.Path) {
        $coreDir = Join-Path (Split-Path $gui.Path) 'bin/hysteria2'
        $core = Get-ChildItem -LiteralPath $coreDir -Filter 'hysteria-windows-*.exe' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($core) { $binary = $core.FullName }
    }
}
$xray = $env:XRAY_BIN
if (-not $xray -and $gui -and $gui.Path) {
    $candidate = Join-Path (Split-Path $gui.Path) 'bin/Xray/xray.exe'
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $xray = $candidate }
}
if (-not $xray) {
    $entry = Get-Command xray -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($entry) { $xray = $entry.Source }
}
if ($ClientPathsOnly) {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    [ordered]@{client=$binary; xray=$xray} | ConvertTo-Json -Compress
    return
}
$profileSource = [IO.File]::ReadAllText((Join-Path $scriptDir 'node_profiles.cjs'))
$bindingSource = [IO.File]::ReadAllText((Join-Path $scriptDir 'client_binding.cjs'))
$runnerSource = [IO.File]::ReadAllText((Join-Path $scriptDir 'fast_hy2.cjs'))
$lf = [Environment]::NewLine
$bundle = "(function(require) {" + $runnerSource + $lf + "})(function(name) {const module={exports:{}};" +
    "if(name === './node_profiles.cjs') {" + $profileSource + $lf + "}" +
    "else if(name === './client_binding.cjs') {" + $bindingSource + $lf + "}" +
    "else throw Error('unknown module'); return module.exports;});"
[ordered]@{
    panel = [IO.File]::ReadAllText((Join-Path $scriptDir 'panel.cjs'))
    runner = $bundle
    helper = Join-Path $scriptDir 'hy2_local.py'
    workspace = (Get-Location).Path
    client = $binary
    xray = $xray
} | ConvertTo-Json -Compress
