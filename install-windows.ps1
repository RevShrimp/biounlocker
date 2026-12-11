#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$clsid = "{A7B4F291-5E8C-4D3A-9B12-7F6E3C8D4A10}"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcDll = Join-Path $root "windows-credential-provider\BioUnlockCredentialProvider.dll"
$dstDll = "C:\Windows\System32\BioUnlockCredentialProvider.dll"
$serviceSrcDir = Join-Path $root "windows-service\bin\Release\net8.0-windows"
$serviceInstallDir = "C:\Program Files\BioUnlock"

if (-not (Test-Path $srcDll)) {
    throw "DLL not found: $srcDll. Build windows-credential-provider first."
}
if (-not (Test-Path (Join-Path $serviceSrcDir "BioUnlock.Service.exe"))) {
    throw "Service exe not found in $serviceSrcDir. Build windows-service first."
}

Write-Host "1. Installing BioUnlockCredentialProvider.dll to System32..."
Copy-Item -Path $srcDll -Destination $dstDll -Force

Write-Host "2. Registering Credential Provider CLSID in Windows Registry..."
New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$clsid" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$clsid" -Name "(Default)" -Value "BioUnlockCredentialProvider"

New-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$clsid" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Classes\CLSID\$clsid" -Name "(Default)" -Value "BioUnlockCredentialProvider"
New-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" -Name "(Default)" -Value $dstDll
Set-ItemProperty -Path "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" -Name "ThreadingModel" -Value "Apartment"

Write-Host "3. Installing BioUnlockService Windows Service..."
New-Item -ItemType Directory -Path $serviceInstallDir -Force | Out-Null
$svc = Get-Service -Name "BioUnlockService" -ErrorAction SilentlyContinue
if ($svc) {
    Stop-Service -Name "BioUnlockService" -Force -ErrorAction SilentlyContinue
    sc.exe delete BioUnlockService | Out-Null
    Start-Sleep -Seconds 1
}

Copy-Item -Path "$serviceSrcDir\*" -Destination $serviceInstallDir -Recurse -Force
$exePath = Join-Path $serviceInstallDir "BioUnlock.Service.exe"
sc.exe create BioUnlockService binPath= "`"$exePath`"" start= auto DisplayName= "BioUnlock Remote Fingerprint Service" | Out-Null
sc.exe description BioUnlockService "Receives cryptographically signed fingerprint unlock requests (Direct/Tailscale or Relay) and unlocks Windows." | Out-Null

Write-Host "4. Adding Windows Firewall rule for Direct/Tailscale WebSocket (TCP 8080, Tailscale subnet 100.64.0.0/10 + LocalSubnet)..."
Remove-NetFirewallRule -DisplayName "BioUnlock Direct WebSocket" -ErrorAction SilentlyContinue
New-NetFirewallRule `
    -DisplayName "BioUnlock Direct WebSocket" `
    -Direction Inbound `
    -Protocol TCP `
    -LocalPort 8080 `
    -RemoteAddress @("100.64.0.0/10", "LocalSubnet") `
    -Action Allow | Out-Null

Write-Host ""
Write-Host "Installation complete!"
Write-Host "Next steps (Tailscale mode):"
Write-Host "  1) Enable Tailscale unattended mode (so it works on Lock Screen): tailscale up --unattended"
Write-Host "  2) Pair your phone:   & `"$exePath`" pair"
Write-Host "  3) Start the service: Start-Service BioUnlockService"
