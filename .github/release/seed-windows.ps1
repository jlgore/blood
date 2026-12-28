# seed-windows.ps1: resolves, preflights, and installs the Windows x86_64 Blood seed pinned in
# .github/release/seed.json (sibling of seed.sh). Every mode fails closed on missing or invalid
# metadata, missing release assets, or SHA-256 mismatches.
param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('resolve', 'preflight', 'install')]
  [string]$Mode,

  [switch]$ExportBdev
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-PinnedSeed {
  $manifestPath = Join-Path $PSScriptRoot 'seed.json'
  if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "Missing seed manifest: $manifestPath"
  }
  $seed = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
  $tag = [string]$seed.tag
  if ($tag -cnotmatch '\Av(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z') {
    throw "Invalid seed tag '$tag' (expected vX.Y.Z)"
  }
  $shaProp = $seed.sha256.PSObject.Properties['windows-x86_64']
  $sha = if ($null -ne $shaProp) { [string]$shaProp.Value } else { '' }
  if ($sha -cnotmatch '\A[0-9a-f]{64}\z') {
    throw "Missing or invalid sha256.windows-x86_64 in .github/release/seed.json for '$tag'"
  }
  return [pscustomobject]@{
    Tag     = $tag
    Version = $tag.Substring(1)
    Sha256  = $sha
    ZipName = "blood-$($tag.Substring(1))-windows-x86_64.zip"
  }
}

$pinned = Get-PinnedSeed

switch ($Mode) {
  'resolve' {
    if ([string]::IsNullOrWhiteSpace($env:GITHUB_ENV)) {
      throw 'GITHUB_ENV is required for -Mode resolve.'
    }
    "BLOOD_SEED_TAG=$($pinned.Tag)" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
    "BLOOD_SEED_SHA256=$($pinned.Sha256)" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
    Write-Host "Pinned seed tag: $($pinned.Tag) (windows-x86_64 sha256: $($pinned.Sha256))"
  }

  'preflight' {
    if ([string]::IsNullOrWhiteSpace($env:GH_TOKEN)) {
      throw 'GH_TOKEN is required for -Mode preflight.'
    }
    if ([string]::IsNullOrWhiteSpace($env:GITHUB_REPOSITORY)) {
      throw 'GITHUB_REPOSITORY is required for -Mode preflight.'
    }
    $apiPath = "repos/$($env:GITHUB_REPOSITORY)/releases/tags/$($pinned.Tag)"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $rawOut = & gh api $apiPath 2>&1
    $rc = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    $outText = ($rawOut | ForEach-Object { [string]$_ }) -join "`n"
    if ($rc -ne 0) {
      throw "Preflight GitHub API query failed closed (exit $rc) for $apiPath : $outText"
    }
    $rel = $outText | ConvertFrom-Json
    $names = @($rel.assets | ForEach-Object { [string]$_.name })
    if (-not (($names -contains $pinned.ZipName) -and ($names -contains 'SHA256SUMS.txt'))) {
      throw "Release '$($pinned.Tag)' does not publish pinned '$($pinned.ZipName)' and SHA256SUMS.txt."
    }
    Write-Host "Preflight: found Windows B0 seed asset '$($pinned.ZipName)' on release '$($pinned.Tag)'."
    $global:LASTEXITCODE = 0
  }

  'install' {
    if ([string]::IsNullOrWhiteSpace($env:GITHUB_ENV)) {
      throw 'GITHUB_ENV is required for -Mode install.'
    }
    if ([string]::IsNullOrWhiteSpace($env:GITHUB_REPOSITORY)) {
      throw 'GITHUB_REPOSITORY is required for -Mode install.'
    }
    $b0Root = "C:\blood-ci-tools\b0-$($pinned.Tag)"
    if ($env:RESTORE_OUTCOME -eq 'failure' -and (Test-Path -LiteralPath $b0Root)) {
      Remove-Item -LiteralPath $b0Root -Recurse -Force
    }
    $b0Exe = Join-Path $b0Root 'bin\blood.exe'
    if (-not (Test-Path -LiteralPath $b0Exe)) {
      $dlDir = Join-Path $env:RUNNER_TEMP "b0-seed-$($pinned.Tag)"
      if (Test-Path -LiteralPath $dlDir) { Remove-Item -LiteralPath $dlDir -Recurse -Force }
      New-Item -ItemType Directory -Force -Path $dlDir | Out-Null
      try {
        & gh release download $pinned.Tag --repo $env:GITHUB_REPOSITORY --pattern $pinned.ZipName --pattern 'SHA256SUMS.txt' --dir $dlDir --clobber
        if ($LASTEXITCODE -ne 0) {
          throw "Failed to download B0 seed $($pinned.Tag) via gh ($LASTEXITCODE)"
        }
        $zipPath = Join-Path $dlDir $pinned.ZipName
        $actualSha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualSha -ne $pinned.Sha256) {
          throw "B0 seed $($pinned.ZipName) SHA-256 mismatch: expected $($pinned.Sha256), got $actualSha"
        }
        $repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
        $installer = Join-Path $repoRoot 'tools\install\install.ps1'
        & pwsh -NoProfile -File $installer `
          -ArchivePath $zipPath `
          -ChecksumsPath (Join-Path $dlDir 'SHA256SUMS.txt') `
          -InstallRoot $b0Root `
          -NoPathUpdate `
          -SkipDoctor
        if ($LASTEXITCODE -ne 0) {
          throw "Failed to install B0 seed $($pinned.Tag) ($LASTEXITCODE)"
        }
      } finally {
        Remove-Item -LiteralPath $dlDir -Recurse -Force -ErrorAction SilentlyContinue
      }
    }
    if (-not (Test-Path -LiteralPath $b0Exe)) {
      throw "B0 seed binary missing at $b0Exe"
    }
    "B0_BLOOD=$b0Exe" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
    if ($ExportBdev) {
      "B0_BDEV=$(Join-Path $b0Root 'bin\bdev.exe')" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
    }
    & $b0Exe --version
    if ($LASTEXITCODE -ne 0) { throw "B0 --version failed ($LASTEXITCODE)" }
  }
}
