#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$clsid = "{A7B4F291-5E8C-4D3A-9B12-7F6E3C8D4A10}"

Write-Host "Stopping and removing BioUnlockService..."
$svc = Get-Service -Name "BioUnlockService" -ErrorAction SilentlyContinue
if ($svc) {
    Stop-Service -Name "BioUnlockService" -Force -ErrorAction SilentlyContinue
    sc.exe delete BioUnlockService | Out-Null
}

Write-Host "Unregistering Credential Provider from Registry..."
Remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$clsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$clsid" -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "Removing Windows Firewall rule..."
Remove-NetFirewallRule -DisplayName "BioUnlock Direct WebSocket" -ErrorAction SilentlyContinue

Write-Host "Removing DLL (if in use by LogonUI, it will be removable after reboot)..."
Remove-Item -Path "C:\Windows\System32\BioUnlockCredentialProvider.dll" -Force -ErrorAction SilentlyContinue

Write-Host "BioUnlock uninstalled."
