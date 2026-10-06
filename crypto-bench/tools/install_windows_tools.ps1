# Fetches the Windows-side tool inputs of the benchmark (rules files). Linux-side tools: tools/install_linux_tools.sh
$ErrorActionPreference = "Stop"
$bin = Join-Path $PSScriptRoot "bin"
New-Item -ItemType Directory -Force $bin | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/polymorf/findcrypt-yara/master/findcrypt3.rules" -OutFile (Join-Path $bin "findcrypt3.rules")
Write-Host "findcrypt3.rules downloaded"
