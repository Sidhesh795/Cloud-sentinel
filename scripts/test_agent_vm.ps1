#requires -Version 5.0
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][uri]$Server,
    [string]$Binary = '.\dist\cloudsentinel-agent.exe',
    [switch]$ExpectSigned
)
$ErrorActionPreference = 'Stop'
$name = 'CloudSentinelAgent'
$dir = Join-Path $env:ProgramFiles 'CloudSentinel'
$exe = Join-Path $dir 'cloudsentinel-agent.exe'
$store = Join-Path $env:ProgramData 'CloudSentinel\agent.dat'
if ((Get-Service $name -ErrorAction SilentlyContinue) -or (Test-Path $store) -or (Test-Path $exe)) {
    throw 'Use a fresh disposable VM with no existing enrollment or service.'
}
function Invoke-Agent {
    & $exe @args | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Agent exited with code $LASTEXITCODE" }
}
function Wait-State($state, $seconds) {
    (Get-Service $name).WaitForStatus($state, [TimeSpan]::FromSeconds($seconds))
}
function Get-AgentService { Get-CimInstance Win32_Service -Filter "Name='$name'" }
function Read-Secret($label) {
    $secure = Read-Host $label -AsSecureString
    return [Net.NetworkCredential]::new('', $secure).Password
}
$tool = (Get-Command signtool.exe -ErrorAction SilentlyContinue).Source
if (-not $tool) { throw 'Run from a Windows SDK developer shell with signtool.exe on PATH.' }
& $tool verify /pa $Binary
$verified = $LASTEXITCODE -eq 0
if ($verified -ne $ExpectSigned.IsPresent) { throw 'Unexpected signature verification result' }
if (-not $ExpectSigned -and (Get-AuthenticodeSignature $Binary).Status -ne 'NotSigned') {
    throw 'Expected a genuinely unsigned executable'
}
if ((Get-FileHash $Binary).Hash -ne (Get-Content "$Binary.sha256" -Raw).Trim()) { throw 'SHA256 mismatch' }

New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item -LiteralPath $Binary -Destination $exe
$token = Read-Secret 'Single-use dashboard enrollment token'
Invoke-Agent enroll --server $Server.AbsoluteUri --token $token
Remove-Variable token
# Expected: Enrolled as DEV-... . Enter that device ID below.
$device = Read-Host 'Enrolled device ID'
$raw = [IO.File]::ReadAllBytes($store)
if ($raw.Length -lt 32 -or [Text.Encoding]::UTF8.GetString($raw) -match 'device_secret|device_id|"server"') {
    throw 'Expected encrypted configuration'
}
icacls.exe $store
# Expected: SYSTEM and BUILTIN\Administrators access.
Invoke-Agent service install
Invoke-Agent service start
Wait-State Running 90
Invoke-Agent service status
# Expected: STATE 4 RUNNING, delayed auto-start, LocalSystem and three restart actions.
sc.exe qc $name
sc.exe qfailure $name
Invoke-Agent service stop
Wait-State Stopped 120
Invoke-Agent service start
Wait-State Running 90
$original = (Get-AgentService).ProcessId
taskkill.exe /F /T /PID $original
if ($LASTEXITCODE -ne 0) { throw 'Unable to terminate the disposable agent process' }
$deadline = [DateTime]::UtcNow.AddSeconds(120)
do {
    Start-Sleep -Seconds 2
    $current = Get-AgentService
} until (($current.State -eq 'Running' -and $current.ProcessId -ne $original) -or [DateTime]::UtcNow -gt $deadline)
if ($current.State -ne 'Running' -or $current.ProcessId -eq $original) { throw 'Recovery failed' }
Write-Output 'PASS crash recovery with a new PID'

$auth = Read-Secret 'Admin or analyst bearer token for this test organization'
$url = $Server.AbsoluteUri.TrimEnd('/') + '/api/agent/devices/' + [uri]::EscapeDataString($device) + '/revoke'
try { Invoke-RestMethod -Method Post -Uri $url -Headers @{Authorization="Bearer $auth"} }
finally { Remove-Variable auth }
Wait-State Stopped 180
$current = Get-AgentService
if ($current.ExitCode -ne 1066 -or $current.ServiceSpecificExitCode -ne 2) { throw 'Expected revoked exit code 2' }
Start-Sleep -Seconds 70
if ((Get-AgentService).State -ne 'Stopped') { throw 'Revoked agent restarted' }
Get-Content (Join-Path $env:ProgramData 'CloudSentinel\logs\agent.log') -Tail 5
# Expected: Credential rejected (revoked or invalid). Re-enroll. Exiting.
Invoke-Agent service uninstall
if (Get-Service $name -ErrorAction SilentlyContinue) { throw 'Service still registered' }
Write-Output 'PASS revocation and uninstall'
