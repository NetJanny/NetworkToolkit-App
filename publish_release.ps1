<#
Builds the installer and publishes it as a GitHub release. Every installed copy is then
offered the new version, so install and try the setup yourself before answering yes.

  1. Raise APP_VERSION in version.py
  2. .\publish_release.ps1 -Notes "What changed"

Needs the GitHub CLI (gh), signed in. The repository is UPDATE_REPO in updater.py.
#>
param(
    [Parameter(Mandatory = $true)][string]$Notes
)

$proj = $PSScriptRoot
$version = (Select-String -Path "$proj\version.py" -Pattern '^APP_VERSION = "(\d+\.\d+\.\d+)"').Matches[0].Groups[1].Value
$repo = (Select-String -Path "$proj\updater.py" -Pattern '^UPDATE_REPO = "([\w.-]+/[\w.-]+)"').Matches[0].Groups[1].Value
if (-not $version -or -not $repo) { Write-Error "Couldn't read the version or the repository name."; exit 1 }

$visibility = gh repo view $repo --json visibility --jq .visibility
if ($LASTEXITCODE -ne 0) { Write-Error "Can't open $repo. Create it on GitHub first, and sign in with: gh auth login"; exit 1 }
if ($visibility -ne "PUBLIC") { Write-Error "$repo isn't public, so installed copies couldn't read it."; exit 1 }

$tags = @(gh release list --repo $repo --limit 1000 --json tagName --jq ".[].tagName")
if ($LASTEXITCODE -ne 0) { Write-Error "Couldn't list the existing releases."; exit 1 }
if ($tags -contains "v$version") { Write-Error "Version $version is already published. Raise APP_VERSION in version.py."; exit 1 }

& "$proj\build_app.ps1" -Installer
if ($LASTEXITCODE -ne 0) { exit 1 }

$setup = "$proj\NetworkToolkit_Builds\NetworkToolkit-Setup-$version.exe"
$hash = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLower()
Write-Host ""
Write-Host "Repository: $repo (public)"
Write-Host "Version:    $version   (already published: $($tags -join ', '))"
Write-Host "File:       $setup ($([math]::Round((Get-Item $setup).Length / 1MB, 1)) MB)"
Write-Host "SHA-256:    $hash"
Write-Host "Notes:      $Notes"
if ((Read-Host "Publish this to everyone? Type yes to continue") -ne "yes") { Write-Host "Nothing was published."; exit 0 }
if ((Get-FileHash $setup -Algorithm SHA256).Hash.ToLower() -ne $hash) { Write-Error "The setup changed while waiting."; exit 1 }

# A file, because Windows PowerShell mangles quotes in arguments to other programs.
$notesFile = New-TemporaryFile
[IO.File]::WriteAllText($notesFile.FullName, $Notes)
gh release create "v$version" $setup --repo $repo --title "Network Toolkit $version" --notes-file $notesFile.FullName
$result = $LASTEXITCODE
Remove-Item $notesFile.FullName
if ($result -ne 0) { Write-Error "Publishing failed. Check the Releases page for a leftover draft."; exit 1 }

$digest = gh api "repos/$repo/releases/tags/v$version" --jq ".assets[0].digest"
if ($digest -ne "sha256:$hash") { Write-Error "GitHub's copy doesn't match the local file. Delete the release."; exit 1 }
Write-Host "Published version $version."
