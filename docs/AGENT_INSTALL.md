# Windows agent installation

Use an elevated Windows PowerShell 5 shell and a trusted NTFS installation directory. In the Phase 7 dashboard, sign in as an admin or analyst, open **Agent Enrollment**, select an active user, issue a token and copy it before leaving the page. Use HTTPS for remote servers.

From the repository root, build the executable or unpack the CI artifact and verify its checksum. The build requires Python 3.12 and installs PyInstaller as a build dependency.

```powershell
python -m pip install pyinstaller==6.16.0
.\scripts\build_agent.ps1
$src = '.\dist\cloudsentinel-agent.exe'
if ((Get-FileHash $src).Hash -ne (Get-Content "$src.sha256" -Raw).Trim()) { throw 'Checksum mismatch' }
$dir = Join-Path $env:ProgramFiles 'CloudSentinel'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$exe = Join-Path $dir 'cloudsentinel-agent.exe'
Copy-Item -LiteralPath $src -Destination $exe
$server = Read-Host 'Server URL'
$token = [Net.NetworkCredential]::new('', (Read-Host 'Enrollment token' -AsSecureString)).Password
& $exe enroll --server $server --token $token | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Enrollment failed' }
Remove-Variable token
& $exe service install | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Installation failed' }
& $exe service start | Out-Host
& $exe service status | Out-Host
```

Append `--quiet` to `enroll` and `service install` for unattended installation. Check the exit status after each command. The PowerShell pipeline waits for the windowless executable. Keep the executable in the administrator-controlled Program Files directory for the lifetime of the service.

The default data directory is `%ProgramData%\CloudSentinel`. A protected ACL grants full control to SYSTEM and Administrators. DPAPI encrypts the entire configuration with machine scope. Run installation as the administrator who enrolled the old agent so it can import that profile’s legacy configuration. Migration verifies the encrypted copy, overwrites the old file, flushes it and unlinks it. Snapshots, SSD remapping and backups can retain earlier copies. For an explicit `CLOUDSENTINEL_AGENT_CONFIG` file, use a trusted parent directory. The encrypted override file also grants access to its owner. A service reads the machine environment, so prefer the default shared path.

The service logs to `logs\agent.log` inside the data directory, with five 1 MiB rotations. An HTTP 401 stops the agent with service-specific exit code 2. Re-enroll with a new token before starting it again. The collector reports Security Center registrations and Defender status. For Defender, signature age of zero or one day counts as current. Missing observations remain unknown.

## Signing

For a PFX file, set `CODESIGN_PFX` to its path and supply `CODESIGN_PASSWORD` if needed. For a certificate installed in the user's store, set `CODESIGN_THUMBPRINT`. Install Windows SDK SignTool and run the build script. A successful signed build passes `signtool verify /pa`. Without credentials the build prints `UNSIGNED BUILD`. A checksum verifies file integrity. SmartScreen can warn for unsigned builds or publishers with limited reputation.

The Windows CI job signs protected-ref manual builds when the `CODESIGN_PFX_BASE64` secret is present. Store its password in `CODESIGN_PASSWORD`. Hardware tokens require a local build or a runner with access to the token.

## VM acceptance

Use a fresh disposable Windows VM per run. From an elevated SDK shell, run the test script against a test organization. The script installs and kills the test service, verifies crash recovery, revokes the enrolled test device, checks that the service stays stopped, and uninstalls it. Supply an admin or analyst API bearer token at the prompt. The current dashboard issues enrollment tokens. Revocation uses the authenticated backend API.

```powershell
.\scripts\test_agent_vm.ps1 -Server https://staging.example.com
# On a second fresh VM with the signed artifact:
.\scripts\test_agent_vm.ps1 -Server https://staging.example.com -ExpectSigned
```

Expected output includes `STATE` of `RUNNING`, `PASS crash recovery with a new PID`, and `PASS revocation and uninstall`. Unsigned verification reports a missing signature. Signed verification succeeds. Inspect `cloudsentinel-agent.exe once` output on a workstation with third-party AV and on Windows Server with Defender.

## Uninstall

```powershell
& $exe service stop | Out-Host
(Get-Service CloudSentinelAgent).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(120))
& $exe service uninstall | Out-Host
```

Uninstall removes the SCM registration. Revoke the device credential before decommissioning the machine. Signing certificate procurement, VM acceptance and MSI packaging are outstanding.

## Pair a gateway session

Apply the database migration with `alembic upgrade head` and distribute the updated agent before requiring pairing. Existing unpaired sessions need a new gateway sign-in when `REQUIRE_AGENT_DEVICE=true`. Keep `LIVE_BEHAVIOR=true` for live devices or provide telemetry for each paired device.

1. Sign in at `/api/enforce/login` and complete MFA if prompted.
2. On the enrolled computer, run `cloudsentinel-agent.exe pair` in an administrator terminal or `python -m agent pair` from the agent source. Keep the existing credential file permissions intact.
3. Enter the code on the gateway pairing page within two minutes. Generating another code replaces the previous one. Keep codes out of logs and chat.

API clients send the user access token as a bearer token and a JSON body containing `pairing_code` to `POST /api/enforce/session`. Use the returned HttpOnly cookie on gateway requests. A user bearer token alone cannot authorize protected resources when pairing is required.

The gateway checks the paired enrollment and its posture on every request. Re-enrollment or revocation invalidates the binding. MFA step-up preserves it. Pairing establishes access to an agent code at sign-in. It cannot prevent someone from relaying that code or replaying a copied session cookie. Per-request proof of possession would require additional client support.
