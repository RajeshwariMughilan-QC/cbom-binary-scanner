param([string]$script)
wsl -d Ubuntu -u root -- bash "/mnt/e/QClairVoyance/binary_analyzer/crypto-bench/tools/$script"
