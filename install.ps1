$ErrorActionPreference = 'Stop'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw 'Python 3.11+ is required (python not found on PATH).' }

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$entries = @($userPath -split ';' | Where-Object { $_ })
$dest = $entries | Where-Object { Test-Path (Join-Path $_ 'cfm.py') } | Select-Object -First 1
if (-not $dest) {
    $dest = Join-Path $env:LOCALAPPDATA ('C' + [guid]::NewGuid().ToString('N').Substring(0, 8))
}
New-Item -ItemType Directory -Force -Path $dest | Out-Null

Copy-Item (Join-Path $src 'cfm.py') (Join-Path $dest 'cfm.py') -Force
Set-Content -Path (Join-Path $dest 'cfm.cmd') -Value "@python `"%~dp0cfm.py`" %*" -Encoding ASCII

if ($entries -notcontains $dest) {
    [Environment]::SetEnvironmentVariable('Path', (($entries + $dest) -join ';'), 'User')
}
Write-Host "Installed. Open a NEW terminal, then run: cfm accounts add <alias>"
