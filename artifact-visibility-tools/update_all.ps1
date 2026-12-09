param(
  [string]$BibPath = "https://chapering.github.io/pubs/hcaipub.bib",
  [string]$SoftwarePath = "_pages/software.html",
  [string]$StatsPath = "artifact_stats.json",
  [string]$RepoCachePath = "baltsers_repos.json",
  [string]$GeneratedDataPath = "software_artifacts.generated.json",
  [string]$CentralGitHubOwner = "baltsers",
  [ValidateSet("url_code", "url_repository", "url_project")]
  [string]$IdentityBy = "url_code",
  [ValidateSet("skip", "public-api")]
  [string]$GitHubMode = "public-api",
  [ValidateSet("auto", "downloads", "stars")]
  [string]$SortBy = "auto",
  [string]$SourceCachePath = "artifact_source.bib",
  [string]$HttpCachePath = "artifact_http_cache.json",
  [double]$CacheHours = 6,
  [string]$Python = "python"
)

$ErrorActionPreference = "Stop"

if ($IdentityBy -ne 'url_code') {
Write-Host "Fetching central GitHub repositories for $CentralGitHubOwner..."
$headers = @{ "Accept" = "application/vnd.github+json"; "User-Agent" = "artifact-visibility-tools" }
if ($env:GITHUB_TOKEN) {
  $headers["Authorization"] = "Bearer $env:GITHUB_TOKEN"
}
$repos = @()
$page = 1
do {
  $url = "https://api.github.com/users/$CentralGitHubOwner/repos?per_page=100&page=$page"
  $batch = Invoke-RestMethod -Uri $url -Headers $headers
  if ($batch.Count -gt 0) {
    $repos += $batch
    $page += 1
  }
} while ($batch.Count -eq 100)
$repos | ConvertTo-Json -Depth 8 | Set-Content -Path $RepoCachePath -Encoding UTF8
}

Write-Host "Collecting publication artifact stats..."
& $Python (Join-Path $PSScriptRoot 'collect_artifact_stats.py') $BibPath $StatsPath `
  --identity-by $IdentityBy `
  --owner $CentralGitHubOwner `
  --repo-cache $RepoCachePath `
  --github-mode $GitHubMode `
  --source-cache $SourceCachePath `
  --http-cache $HttpCachePath `
  --cache-hours $CacheHours
if ($LASTEXITCODE -ne 0) { throw 'Artifact stat collection failed.' }

Write-Host "Appending/updating generated artifact table in $SoftwarePath..."
& $Python (Join-Path $PSScriptRoot 'build_software_table.py') `
  --bib $SourceCachePath `
  --stats $StatsPath `
  --repos $RepoCachePath `
  --input $SoftwarePath `
  --output $SoftwarePath `
  --generated $GeneratedDataPath `
  --identity-by $IdentityBy `
  --sort-by $SortBy
if ($LASTEXITCODE -ne 0) { throw 'Artifact table generation failed.' }

Write-Host "Updated $SoftwarePath"
