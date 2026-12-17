<#
Builds NetworkToolkit with PyInstaller.

Default: folder build (NetworkToolkit_Builds\NetworkToolkit\NetworkToolkit.exe + _internal\).
  Starts much faster, because a one-file exe has to unpack ~70 MB (PyQt6, numpy,
  matplotlib) to a temp folder on every single launch.

  .\build_app.ps1            # folder build (fast startup)  -> share the whole folder
  .\build_app.ps1 -OneFile   # single exe (slower startup)
  .\build_app.ps1 -Installer # NetworkToolkit-Setup-<version>.exe -> best to share; can update itself

The version number comes from version.py. -Installer needs Inno Setup 6.
#>
param(
    [switch]$OneFile,
    [switch]$Installer
)

if ($OneFile -and $Installer) { Write-Error "Use -OneFile or -Installer, not both."; exit 1 }

$proj = $PSScriptRoot
$w = "$env:TEMP\ntk_build"
$d = "$proj\NetworkToolkit_Builds"

if ($Installer) {
    $iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
              "$env:ProgramFiles\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $iscc) {
        Write-Error "Inno Setup 6 is needed. Install it with: winget install --id JRSoftware.InnoSetup --exact"
        exit 1
    }
    $match = Select-String -Path "$proj\version.py" -Pattern '^APP_VERSION = "(\d+\.\d+\.\d+)"' | Select-Object -First 1
    if (-not $match) { Write-Error "version.py needs a line like: APP_VERSION = ""1.2.3"""; exit 1 }
    $version = $match.Matches[0].Groups[1].Value
    # Built in the temp folder, so a copy of the app running from NetworkToolkit_Builds is left alone.
    $setupDir = $d
    $d = "$env:TEMP\ntk_installer"
}

# Plain string, not @(...): PowerShell unwraps a one-item array returned from `if`,
# and splatting the resulting string would pass it one character at a time.
$modeArg = if ($OneFile) { "--onefile" } else { "--onedir" }
# Folder where the exe ends up. The app keeps its data in %LOCALAPPDATA%\NetworkToolkit.
$appDir = if ($OneFile) { $d } else { "$d\NetworkToolkit" }

# Older builds kept settings.ini / hostcache.json next to the exe, and PyInstaller is
# about to wipe that folder: move them to the user profile first (if they are newer).
$dataDir = "$env:LOCALAPPDATA\NetworkToolkit"
New-Item -ItemType Directory -Force $dataDir | Out-Null
foreach ($name in @("settings.ini", "hostcache.json")) {
    $old = "$appDir\$name"
    $new = "$dataDir\$name"
    if (-not (Test-Path $old)) { continue }
    if (Test-Path $new) {
        if ((Get-Item $old).LastWriteTime -le (Get-Item $new).LastWriteTime) { continue }
        Copy-Item $new "$new.bak" -Force
    }
    Copy-Item $old $new -Force
    Write-Host "Moved $name to $dataDir"
}

# Resources are listed one by one so that nothing else in extras (such as an old local copy
# of Ookla's speedtest.exe, which may not be redistributed) ends up in the build.
& "$proj\.venv\Scripts\python" -m PyInstaller --noconfirm --clean --windowed $modeArg `
    --name NetworkToolkit `
    --icon "$proj\extras\app_icon.ico" `
    --add-data "$proj\extras\app_icon.ico;extras" `
    --add-data "$proj\extras\oui.csv;extras" `
    --add-data "$proj\extras\web_links.json;extras" `
    --add-data "$proj\extras\ip_presets.json;extras" `
    --add-data "$proj\settings.ini;extras" `
    --add-data "$proj\LICENSE;extras" `
    --exclude-module tkinter `
    --workpath $w --distpath $d --specpath $w `
    "$proj\network_scanner.py"

if ($LASTEXITCODE -ne 0) { Write-Error "PyInstaller failed."; exit 1 }
if (-not $Installer) {
    Write-Host "Built: $appDir\NetworkToolkit.exe"
    exit 0
}

& $iscc /Qp "/DAppVersion=$version" "/DSourceDir=$appDir" "/DOutputDir=$setupDir" "$proj\installer\NetworkToolkit.iss"
if ($LASTEXITCODE -ne 0) { Write-Error "Inno Setup failed."; exit 1 }
Write-Host "Built: $setupDir\NetworkToolkit-Setup-$version.exe"
