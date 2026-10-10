# Windows wrapper: .\benchmark.ps1 [runner.py benchmark flags]   e.g.  .\benchmark.ps1 --sample 200 --label smoke
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$py = Join-Path (Split-Path -Parent $here) ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }
& $py (Join-Path $here "runner.py") benchmark @args
exit $LASTEXITCODE
