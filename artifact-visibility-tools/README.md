# Artifact Visibility Tools

Regenerates the artifact table for `chapering.github.io/_pages/software.html` without removing the original page content.

## What It Does

- Downloads `https://chapering.github.io/pubs/hcaipub.bib` when no `--bib` is supplied. A local path or another HTTP(S) URL can be supplied explicitly.
- Groups papers by the repository in `url_code`; its basename and link fill the Artifact column. GitHub and Bitbucket repositories are supported, including owners other than `baltsers`. Papers without a repository in `url_code` are skipped; repositories that return a definite 404 are skipped too. A rate-limited or inaccessible repository is not treated as nonexistent.
- Uses `url_code`, `url_backup`, `url_backup2`, `url_project`, `url-alternative` and `url_alternative` for code links.
- Uses `url_dataset`, `url_backup`, `url_backup2`, `url_project`, `url_zenodo`, `url_figshare`, `url-alternative` and `url_alternative` for archival links.
- Routes each link to its actual host/API. Includes additional legacy artifact links such as `url_docker`, `url_repo2` and the `url_fighsare` spelling. Lists all distinct alternatives across all papers sharing the primary repository.
- Deduplicates repeated URLs, case variants of repository URLs, and DOI/record aliases for Zenodo and public Figshare articles before totaling counters.
- Alternative-link labels identify the hosting platform (for example, Zenodo or Figshare) even when the saved link is a DOI. The original DOI link is retained; unrecognized DOI destinations remain labeled DOI.
- SourceForge links are labeled `Sourceforge`. Repeated alternatives on one platform are numbered within each artifact row (for example, `BitBucket1`, `BitBucket2`, or `GitHub1`, `GitHub2`). A single link keeps the plain platform name.
- Extracts Available/Functional/Reusable/Reproduced/Replicated badges from `note`.
- Missing badge notes are displayed as `Not recorded`, not as a claim that the artifact has no badges. Each row's generated data includes citation keys and the notes supporting its badges.
- The All artifacts footer summarizes counts for every badge category. Each artifact counts once per category even when several associated papers report the same badge.
- Totals statistics across the central repository plus all alternative artifacts.
- Appends or replaces only the block between:
  - `<!-- BEGIN AUTO-GENERATED ARTIFACT TABLE -->`
  - `<!-- END AUTO-GENERATED ARTIFACT TABLE -->`
- Keeps original software page content intact.
- Refreshes public GitHub, Zenodo and public Figshare counters in the browser while preserving the snapshot if a request fails. Bitbucket counters are refreshed by the Python collector.
- Sorts descending by downloads when positive download counts exist; otherwise by stars. Stars break ties in downloads. Column buttons retain manual sorting during refresh.

## Run

From the root of `chapering.github.io`:

```powershell
python .\artifact-visibility-tools\update_all.py
```

The complete production workflow uses Python 3.10+ and its standard library. No PowerShell scripts, execution-policy changes, pip packages, or Node.js installation are required. The legacy `.ps1` wrappers are not included in the Python-only ZIP.

Optional examples:

```powershell
python .\artifact-visibility-tools\update_all.py --bib pubs/hcaipub.bib
python .\artifact-visibility-tools\update_all.py --sort-by stars
python .\artifact-visibility-tools\update_all.py --software _pages/software.html
py -3 .\artifact-visibility-tools\update_all.py
```

Use `python update_all.py --help` from the tool directory to see all options. The Python interpreter used to launch this command is also used for collection and table generation. By default, all relative paths are resolved against the parent of the tool directory (the website root), even when the caller's working directory is elsewhere. Override that location with `--project-root PATH`.

To use the older `url_project` grouping behavior explicitly:

```powershell
python .\artifact-visibility-tools\update_all.py --identity-by url_project
```

The collector prints progress per unique linked source, not per table row. It saves the exact input snapshot as `artifact_source.bib`, then the builder uses that same snapshot. Your supplied source bibliography is never edited. Only the generated table block is updated in the software page.

GitHub collection is enabled by default. Metadata is fetched in batches per owner, responses are cached in `artifact_http_cache.json` for six hours, and previous successful statistics survive API failures. The unauthenticated GitHub request budget is capped at 45 fresh requests per run; subsequent missing details remain cached or N/A. GitHub/Bitbucket refreshes stop after a rate-limit response instead of repeatedly hitting that service. `GITHUB_TOKEN` is read only from the environment and is never embedded in the page or stored in the cache. A token increases the available collection budget. Browser requests are memoized, locally cached for one hour, limited to two workers and capped at 40 fresh GitHub requests per page visit. These limits mean a full refresh of every repository cannot be guaranteed when unauthenticated.

To skip GitHub API calls explicitly or force a fresh Python collection:

```powershell
python .\artifact-visibility-tools\update_all.py --github-mode skip
python .\artifact-visibility-tools\update_all.py --force-refresh
```

Old identity modes remain opt-in: `--identity-by url_repository` or `--identity-by url_project`. These modes refresh the central repository list in Python, using the existing cache if a refresh fails. The BibTeX repository-matching subtool below still writes `url_repository`; the new default artifact index reads `url_code` directly.

## Incremental Updates

Incremental collection is the default. The first run of this version establishes a source index; prior counter values are retained when a refresh is unavailable. Later runs compare entry fingerprints and canonical source identities, log paper additions/changes/removals, and list only sources selected for checking. Metadata-only changes (titles, authors, badges, etc.) update the table without rechecking unchanged links. DOI/record aliases reuse the same source record. Removed sources and papers disappear from the output.

Successful unchanged sources are reused for 24 hours by default. Counts can change without any BibTeX edits, so expired sources are checked periodically. Failures and rate-limited sources retain old counters and have a one-hour retry delay; partial or stale-cache responses do not become fresh successful observations. Request limits and provider circuit breakers still apply. Source checks are separate from the six-hour individual HTTP-response cache.

```powershell
python .\artifact-visibility-tools\update_all.py --refresh-hours 48
python .\artifact-visibility-tools\update_all.py --changed-only
python .\artifact-visibility-tools\update_all.py --force-refresh
```

`--changed-only` disables age-based refresh of successful unchanged sources; due failed-source retries still run. `--force-refresh` checks all sources and bypasses fresh HTTP response caches, while still honoring `--github-mode skip` and provider request limits. `--cache-hours` controls only HTTP response reuse, not selection of unchanged sources.

Keep `artifact_stats.json`, `artifact_http_cache.json`, and `artifact_update_state.json` between runs. The source snapshot is `artifact_source.bib`. The success manifest is advanced only after collection and page generation finish successfully; it can be relocated with `--state PATH`. If table inputs, configuration, generator code, page, and generated data are unchanged, table generation is skipped. Identical output files are not rewritten. The program still reads/parses the bibliography to discover changes, including downloading it when using the online default.

## Source Validation

The default is still the published online bibliography. Local edits do not affect that online file until the website publishes them. To build immediately from the curated local bibliography, use:

```powershell
python .\artifact-visibility-tools\update_all.py --bib pubs/hcaipub.bib
```

When using the online default, the tool compares the selected snapshot with local `pubs/hcaipub.bib`, if present, and warns about local-only papers or badge notes missing online. It does not silently merge different sources. Every generated page records its input filename/URL, content hash and entry count in `window.LAB_ARTIFACT_INPUT`.

Before writing a table in the default `url_code` mode, every artifact is validated against its input papers: primary repository name/link, all associated citation keys/papers, badge union and supporting notes, alternative links, source deduplication, and arithmetic for each counter. A mismatch stops generation. `artifact_audit.json` records the full audit and every skipped paper, including papers with badges but no `url_code`. Override the report path with `--audit PATH`. The report is also covered by the incremental success manifest. This validates extraction/aggregation, not the freshness of a remote API value; unavailable refreshes still retain cached values.

## Add Repository URLs to BibTeX

This separate tool updates a BibTeX file in place by matching each paper title to repositories under `https://github.com/baltsers`. It writes the central repository into `url_repository`; if more than one central repo matches, it writes the remaining links as `url_repo2`, `url_repo3`, and so on. Entries with no match are left unchanged.

Dry run:

```powershell
python .\artifact-visibility-tools\add_repository_urls.py pubs/hcaipub.bib --dry-run
```

Update the `.bib` file in place:

```powershell
python .\artifact-visibility-tools\add_repository_urls.py pubs/hcaipub.bib
```

Refresh GitHub repository and README caches before matching:

```powershell
python .\artifact-visibility-tools\add_repository_urls.py pubs/hcaipub.bib --refresh-repos --refresh-readmes
```

## Notes

- GitHub traffic views are not public through unauthenticated APIs, so GitHub-backed artifact views remain `N/A`.
- Figshare `/s/...` private/share links often do not expose public counters through the article API.
- Public Figshare article/DOI counters use the [Figshare statistics API](https://docs.figshare.com/v2/#stats_totals). Zenodo DOI links use the record API.
- GitHub watchers are subscriber counts when available. Open issues exclude open PRs; missing API responses remain N/A rather than being reported as zero.
- Original lab page content is retained. No publishing or deployment is performed.

## Verification

```powershell
python -m unittest discover -s artifact-visibility-tools -p "test_*.py" -v
```

Tests include repeated end-to-end Python runs, no-op file timestamps, additions/removals, metadata-only edits, expiration/forced refresh, failure cooldown, source preservation, page preservation, platform labels, badge totals, and success-manifest failure handling. They require no network access.
