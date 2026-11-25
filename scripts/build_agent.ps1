[CmdletBinding()]
param([switch]$SignOnly, [string]$TimestampUrl = 'http://timestamp.digicert.com')
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $exe = 'dist\cloudsentinel-agent.exe'
    if (-not $SignOnly) {
        python -m PyInstaller --clean --noconfirm --workpath build\pyinstaller --distpath dist agent\build\agent.spec
        if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed' }
    }
    if ($env:CODESIGN_PFX -or $env:CODESIGN_THUMBPRINT) {
        $tool = (Get-Command signtool.exe -ErrorAction SilentlyContinue).Source
        if (-not $tool) {
            $sdk = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
            $tool = (Get-ChildItem "$sdk\*\x64\signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1).FullName
        }
        if (-not $tool) { throw 'Install Windows SDK SignTool' }
        $options = @('sign','/fd','SHA256','/tr',$TimestampUrl,'/td','SHA256')
        if ($env:CODESIGN_THUMBPRINT) { $options += @('/sha1',$env:CODESIGN_THUMBPRINT) }
        else {
            $options += @('/f',$env:CODESIGN_PFX)
            if ($env:CODESIGN_PASSWORD) { $options += @('/p',$env:CODESIGN_PASSWORD) }
        }
        & $tool @options $exe
        if ($LASTEXITCODE -ne 0) { throw 'Signing failed' }
        & $tool verify /pa $exe
        if ($LASTEXITCODE -ne 0) { throw 'Authenticode verification failed' }
    } elseif ($SignOnly) { throw 'Signing credentials missing' }
    else { Write-Warning 'UNSIGNED BUILD' }
    (Get-FileHash -Algorithm SHA256 $exe).Hash | Set-Content -Encoding Ascii "$exe.sha256"
} finally { Pop-Location }
