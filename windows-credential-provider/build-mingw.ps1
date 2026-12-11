$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$outDll = Join-Path $dir "BioUnlockCredentialProvider.dll"

Write-Host "Compiling BioUnlockCredentialProvider.dll (x64) with g++..."
& g++ -std=c++17 -O2 -shared `
    (Join-Path $dir "BioUnlockCredentialProvider.cpp") `
    (Join-Path $dir "BioUnlockCredentialProvider.def") `
    -o $outDll `
    -static-libgcc -static-libstdc++ `
    -lole32 -lsecur32 -lshlwapi -ladvapi32 -luuid

if ($LASTEXITCODE -ne 0) {
    throw "Compilation failed with exit code $LASTEXITCODE"
}
Write-Host "Built successfully: $outDll"
