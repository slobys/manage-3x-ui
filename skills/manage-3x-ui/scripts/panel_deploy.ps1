param(
    [Parameter(Mandatory)][ValidateSet("form","submit","retry","receipt","open","mcp-form","mcp-submit","mcp-add","mcp-list","mcp-status")][string]$Mode,
    [ValidatePattern("^[0-9a-f]{32}$")][string]$Id,
    [ValidatePattern("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")][string]$Name,
    [ValidatePattern("^XUI1\.[A-Za-z0-9_.-]+$")][string]$Envelope,
    [string]$Visual,
    [string]$State
)
$ErrorActionPreference = "Stop"
$pythonCmd = Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$dataDir = if ($env:XUI_DATA_HOME) { $env:XUI_DATA_HOME } else { Join-Path ([Environment]::GetFolderPath("LocalApplicationData")) 'manage-3x-ui' }
$candidates = @($env:XUI_DEPLOY_PYTHON, $env:XUI_PYTHON, (Join-Path $dataDir 'venv/Scripts/python.exe'), $pythonCmd.Source)
$runtime = $null
$required = if ($Mode -in @('submit','retry')) { "('cryptography','paramiko')" } else { "('cryptography',)" }
foreach ($candidate in $candidates) {
    if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        & $candidate -c "import importlib.util as u,sys;sys.exit(not all(u.find_spec(x) for x in $required))" 2>$null
        if ($LASTEXITCODE -eq 0) { $runtime = $candidate; break }
    }
}
if (-not $runtime) { throw "The Python runtime needs $required. Set XUI_DEPLOY_PYTHON to its executable." }
$arguments = @('-B','-X','utf8',(Join-Path $PSScriptRoot 'panel_deploy.py'),$Mode)
if ($Mode -eq 'mcp-status') {
    if (-not $Name) { throw 'The registered MCP name is required.' }
    $arguments += $Name
} elseif ($Mode -in @('open','retry','receipt','mcp-add')) {
    if (-not $Id) { throw 'The original deployment card ID is required.' }
    $arguments += $Id
}
if ($State) { $arguments += @('--state',$State) }
if ($Visual) { $arguments += @('--visual',$Visual) }
if ($Mode -in @('submit','mcp-submit')) {
    if (-not $Id -or -not $Envelope) { throw 'The original encrypted deployment submission is required.' }
    $OutputEncoding = [Text.UTF8Encoding]::new($false)
    $prefix = [string]([char]0x90E8)+[char]0x7F72+' 3X-UI '+[char]0x00B7+' '
    if ($Mode -eq 'mcp-submit') { $prefix = [string]([char]0x63A5)+[char]0x5165+' 3X-UI MCP '+[char]0x00B7+' ' }
    ($prefix+$Id+[System.Environment]::NewLine+$Envelope) | & $runtime @arguments
} else {
    & $runtime @arguments
}
exit $LASTEXITCODE
