# SCEN installer for Windows (PowerShell).
#   irm https://scen.buildonhq.org/install.ps1 | iex
# Downloads one file (scen.pyz) into %USERPROFILE%\.scen, adds a `scen` command, then runs a safe demo.
# Needs only Python 3.8+. No pip, no git, no admin rights.
$ErrorActionPreference = "Stop"
$url = "https://scen.buildonhq.org/scen.pyz"
$dir = Join-Path $env:USERPROFILE ".scen"

Write-Host ""
Write-Host "  SCEN installer"
Write-Host "  --------------"

$py = $null
foreach ($c in @("py", "python", "python3")) {
  if (Get-Command $c -ErrorAction SilentlyContinue) {
    try {
      & $c -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" 2>$null
      if ($LASTEXITCODE -eq 0) { $py = (Get-Command $c).Source; break }
    } catch {}
  }
}
if (-not $py) {
  Write-Host "  SCEN needs Python 3.8 or newer, and it isn't installed yet."
  Write-Host "  Install it with:  winget install Python.Python.3.12"
  Write-Host "  or download it:   https://www.python.org/downloads/  (tick 'Add python.exe to PATH')"
  Write-Host "  Then open a new PowerShell window and run this installer again."
  return
}

New-Item -ItemType Directory -Force -Path $dir | Out-Null
Write-Host "  Downloading SCEN..."
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile (Join-Path $dir "scen.pyz")

$launcher = Join-Path $dir "scen.cmd"
Set-Content -Path $launcher -Encoding ASCII -Value "@echo off`r`n`"$py`" `"%USERPROFILE%\.scen\scen.pyz`" %*"

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
if (-not ($userPath.Split(";") -contains $dir)) {
  [Environment]::SetEnvironmentVariable("Path", ($userPath.TrimEnd(";") + ";" + $dir).TrimStart(";"), "User")
}
$env:Path = "$env:Path;$dir"

$version = & $py (Join-Path $dir "scen.pyz") version
Write-Host "  Installed. Version: $version"
Write-Host ""
Write-Host "  Running a safe demo on a fake project (none of your files are read)..."
Push-Location $dir
& $py (Join-Path $dir "scen.pyz") demo
Pop-Location
Write-Host ""
Write-Host "  Done. Open a new PowerShell window, then scan your own project with:"
Write-Host "    scen scan C:\path\to\your\project"
Write-Host ""
