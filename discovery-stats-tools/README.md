# Real-world discovery evidence scanner

Python 3.10+ read-only scanner for publication PDFs and their public linked
artifacts. It extracts **evidence candidates**, not invented discovery totals.
There is no paid service or API key requirement. Artifact code is never run.

## Run

From the directory containing this package:

```powershell
python -m pip install -r .\discovery-stats-tools\requirements.txt
python .\discovery-stats-tools\scan_discoveries.py
```

The default input is `D:\GithubRepo\chapering.github.io\pubs`, recursively.
The default output is `results` inside the tool directory
(`discovery-stats-tools/results`), independent of the current working directory.
Neither the source PDFs nor the BibTeX file is modified. PowerShell script
execution policies are irrelevant: the entry points are Python programs.

```powershell
python .\discovery-stats-tools\scan_discoveries.py "D:\other\papers" --output "D:\other\results"
python .\discovery-stats-tools\scan_discoveries.py --bib "D:\other\publications.bib"
python .\discovery-stats-tools\scan_discoveries.py --offline
python .\discovery-stats-tools\scan_discoveries.py --cached-only
```

## What Is Collected

- Every extractable page of every PDF, including supplementary/local versions
  and dissertations. Low-text pages and extraction failures are listed.
- Quoted passages concerning zero-days, vulnerabilities, faulty/bad patches,
  privacy findings, disclosure, confirmation, fixes, CVEs and involved entities.
  Counts and written-out numbers are candidates requiring scope review.
- CVE identifiers mentioned, separately from claims that a CVE was newly assigned.
- Artifact links in associated BibTeX `url_*` fields and explicit artifact/code/
  disclosure contexts in PDFs. The nearby `hcaipub.bib` is used when available.
  PDF-to-BibTeX matching uses exact PDF filenames and known version suffixes;
  unmatched PDFs are still scanned under content-based IDs, not guessed titles.
- Relevant README/documentation, CSV/TSV/JSON records, HTML and PDF reports inside
  public GitHub/Bitbucket ZIP archives; Zenodo/Figshare descriptions and readable
  linked files; linked public disclosure/issue/PR/CVE pages when reachable.
- For oversized/unavailable GitHub archives, relevant directories/files are also
  inspected through the public GitHub contents API (subject to its rate limits).
  Linked vulnerability/report directories are followed, not just root READMEs.
- CSV/JSON table row counts, raw status counts and explicit CVE-column values.
  Explicit project/app/developer/vendor column values are inventoried as well.
  These are **record inventories**, not automatically new discoveries.

Repository links seen only in PDF prose receive README-only inspection: they may
be dependencies or subjects, not the authors' own artifact. BibTeX-linked repos
receive archive inspection. Link associations do not prove discovery attribution.
Generic source files/exploit programs are not executed or interpreted as reports.

## Outputs

| File | Contents |
| --- | --- |
| `report.html` | Public-facing research impact page; no internal downloads or evidence ledger |
| `audit_report.html` | Internal searchable evidence ledger, review states and methodology |
| `findings.json` | Complete claims, per-paper index, scope warnings and summary |
| `claims.csv` | Evidence candidates, quoted text, metrics and source locations |
| `paper_summary.csv` | Per-paper candidate values, never sums |
| `reviewed_claims.csv` | Explicitly accepted claims only |
| `reviewed_metrics.csv` | Accepted metric values with scope and quoted evidence |
| `artifact_coverage.json` | Fetch failures, omitted files, limits and provenance |
| `artifact_documents.json` | Document/page manifest and cached-text locations |
| `artifact_tables.json` | Raw table inventories, not discovery totals |
| `pdf_inventory.json` | PDF hashes, match method, page counts and failures |
| `artifact_seeds.json` | Original links and their associations |
| `run.json` | Input paths, timing and run settings |
| `summary_statistics.json` | Reconciled per-paper discovery counts, totals, CVE IDs and evidence |
| `summary_statistics.csv` | Flat per-paper summary plus a clearly labeled reported-count sum |
| `summary_evidence.csv` | Source excerpts and locators supporting summary cells |
| `measured_findings.csv` | Measured security/privacy outcomes, categories, units and source evidence |

## Summary Statistics

The report starts with found/confirmed/fixed summary tables for vulnerability
discovery and privacy findings. The original evidence ledger is generated
separately in `audit_report.html` and is not linked from the public page.
These include zero-days, bad patches, affected projects, privacy issues, apps,
developers/organizations, responsible-disclosure counts and CVE assignments/IDs.
Measured findings do not require developer confirmation: the scanner also
collects potential security/privacy implications, policy deficiencies, exposed
keys, data-leakage sources, risk-assessed apps/app pairs and known vulnerable
library occurrences. Their units and qualifications are preserved. Categories
and examined populations are context, not extra findings to add to a parent
count. Percentages are never multiplied into invented absolute counts.
Exact disjoint policy-status subgroups are combined only when their counts
reconcile with the stated full population and complete-policy subgroup.
Identical, source-matched SPI cohort statements repeated in conference/journal
versions contribute once to the corresponding measurement total. Unique SPIs
and individual SPI occurrences remain separate quantities.
Counts of projects are stage-specific when the paper supplies the information
or an unambiguous new-vulnerability status table permits counting distinct rows.

Under the requested definition, explicitly new/previously unknown bugs and
vulnerabilities count as zero-days. Study populations, synthetic injections,
known vulnerabilities, retrospective benchmark cases and prior-work results do
not become discoveries. Generic bug counts without novelty are not promoted.
Apps, developers and issues are different units: 12 developers confirming
reports does not establish 12 distinct confirmed issues.

Summary cells are labeled `source reviewed`, `automatic summary`, or conflicting.
Automatic summaries are heuristic extractions, not independently verified facts.
Opening-page outcome statements are prioritized; explicit review annotations
override automatic alternatives. Repeated statements/versions are not added
together. Equally ranked conflicting values are shown and excluded from totals;
all other observations remain in JSON for scope review. Disjoint multilingual
and single-language counts can be combined with the arithmetic documented.

Headline sums are **sums of per-paper reported counts, not unique lab totals**.
Poster/full-paper extensions, dissertations, overlapping app populations and
shared findings may overlap across papers. Source-reviewed subtotals are shown
separately. Bad patches are a subset of zero-days, never an additional category
to add to them. Missing public counts display as `-`, not zero; the internal
audit report retains the more explicit `Not reported` wording.

Assigned CVE IDs must have assignment/discovery evidence; a CVE merely cited in
related work or a known-vulnerability benchmark is excluded from that list.
Existing CVE IDs whose patches are bad have a **separate list** and are not
counted as newly assigned CVEs. A paper's assigned-CVE count can exceed the
number of IDs it publishes; the tool does not invent the missing IDs.
The per-paper CVE counts and their total use assignment counts, **not** the size
of the available ID list. For example, PatchAudit 1 + PolyCruise 8 + PolyFuzz 5 = 14
assignments even if fewer than 14 identifiers are available in the fetched
artifacts. Other papers' assignments are added separately. ID-list coverage
and extraction/review details remain in the internal JSON and audit report.
Public CVE list headings show the number of distinct identifiers in parentheses.
`cve_annotations.json` retains explicit publication-owner confirmations that are
not yet present in the downloaded evidence. Each annotation records a paper ID,
CVE, category (`assigned` or `bad_patched`), exact confirmation quote, reviewer,
and reference URL. These supplement identifier lists without increasing reported
assignment counts; the audit evidence identifies their author-confirmed origin.
An explicitly patched illustrative subset establishes only a lower bound,
displayed as `>=`, not an exact full-paper fix count. CSV/JSON include the bound.

For standalone hosting, publish **only `report.html`** (it is self-contained).
For your Jekyll website, copy `results/report.jekyll.html` to
`_pages/report.html`. This version uses `layout: archive`, `author_profile: true`,
and `permalink: /report/`, keeping the site's top navigation and author sidebar
around the report in the right-hand content column. Its CSS is scoped to the
report, and it contains no nested HTML document. Do not use the plain `report.html` under
`_pages`: it has no Jekyll permalink. Commit and push the page, then allow the
GitHub Pages deployment to finish before visiting `/report/`.
The page sets `hide_title: true` to start directly at Discovery Highlights.
Your site's `_layouts/archive.html` checks `page.hide_title` alongside its
existing overlay conditions when deciding whether to render the page heading.
Other pages keep their existing titles.
Keep `discovery-stats-tools` in `_config.yml`'s `exclude` list so Jekyll does
not publish internal results or build the generated source a second time.
Keep `audit_report.html`, CSV/JSON outputs and the extraction cache private.
The public page contains no local file links, review-status labels, internal
download links, or embedded evidence records. Its CVE links point to CVE records.

Rebuild summaries from an existing output/cache without downloading or extracting
the PDFs again (also useful when upgrading from the original tool):

```powershell
python .\discovery-stats-tools\summarize_discoveries.py
```

In Ubuntu/WSL, use your virtual environment and forward-slash paths:

```bash
~/.venvs/discovery-stats/bin/python ./discovery-stats-tools/summarize_discoveries.py
~/.venvs/discovery-stats/bin/python ./discovery-stats-tools/scan_discoveries.py /mnt/d/GithubRepo/chapering.github.io/pubs
```

The normal scan and review commands also rebuild the summary automatically.

Open `report.html` for the public impact page or `audit_report.html` for internal
checking. Internal locators identify a PDF path, 1-based
physical PDF page, SHA256, artifact URL, or archive member and content hashes.
PDF cover pages count: physical page numbers may differ from printed numbers.
Normalized quoted text can have whitespace, ligature and line-wrap corrections.

## Evidence Rules And Review

Every automatic claim is `needs_review`, including plausible scalar counts.
Detection is rule-based, **not a substitute for semantic reading**. It can miss
claims and misclassify nearby numbers. Attribution, new versus historical bugs,
unit (apps versus issues), benchmark population, stages and overlap require review.
Multiple values for a metric are scope-review warnings, not necessarily conflicts.
Unknown, inaccessible or unmentioned numbers are never replaced with zero.

No unique lab-wide total is inferred: the same vulnerability can appear in a
paper, dissertation, artifact, CVE list and later paper. Exact repeated passages
in the same paper's versions are merged, retaining other source locations.
Different passages and papers are not assumed to describe distinct discoveries.
Accepted claims are **source-reported** unless independently verified elsewhere.

Create a JSON review file keyed by claim ID from `claims.csv` or `findings.json`:

```json
{
  "COPY_AN_EXISTING_CLAIM_ID": {
    "decision": "accept",
    "reviewer": "Your name",
    "note": "Verified the source page and the unit of measurement",
    "metrics": [
      {
        "metric": "vulnerabilities_developer_confirmed",
        "value": 7,
        "number_text": "7",
        "scope": "Developer-confirmed subset of newly found vulnerabilities",
        "basis": "author_reported"
      }
    ]
  }
}
```

The literal number must occur in the excerpt, parse to the value, and have a
scope and reviewer. This prevents unsupported numbers but does not independently
prove interpretation. A reviewer must check that the number belongs to that unit.
Use `"decision": "reject"` for irrelevant/prior-work/benchmark candidates.
Review files are human assertions: do not accept machine candidates en masse.

Apply without downloading or rescanning:

```powershell
python .\discovery-stats-tools\review_findings.py .\discovery-stats-tools\results reviews.json
```

Or retain decisions on a new run with `--reviews reviews.json`. An absent claim
ID stops review application instead of silently applying a stale annotation.

## Incremental Updates And Bounds

PDF extraction is cached by SHA256. Unchanged PDFs are not re-extracted. New or
changed PDFs are extracted; claims and links are recomputed from cached text so
rule/BibTeX updates take effect. HTTP bodies (including failed fetch metadata)
are cached for 24 hours; unchanged cached artifacts are not downloaded again.
After TTL, artifacts are refreshed. There is no reliable universal change signal
for all public hosts. Archive/text parsing is rerun locally on each invocation.
Keep the output cache directory to preserve incremental behavior.
`--offline` scans PDFs only; `--cached-only` also reuses artifact bodies (even
expired ones), with no network calls. Missing cached artifacts are logged.

Defaults: depth 3, 3,000 artifact documents/pages, 100 archive documents per
artifact, 2,000 URLs, 32 MB/download, 512 MB of newly downloaded data/run. Archive
members are additionally capped at 8 MB/member and 100 MB uncompressed/archive.
Limits, unsupported files and omissions are logged; reaching them is not success
at exhaustive coverage. Source-code fixtures and vendored directories are skipped.

```powershell
python .\discovery-stats-tools\scan_discoveries.py --max-depth 4 --max-docs-per-artifact 300 --max-artifact-documents 6000 --max-download-mb 64 --max-total-download-mb 2048
```

Per-file size failures are reused until cache expiry or an increased file cap.
Total-budget failures can be resumed next run using already downloaded bodies.
On HTTP 429 / explicit rate exhaustion, refreshes to that provider pause for the
run; no rapid retries. Fresh cached copies still work. Expired successful cache
is retained on refresh failure and is labeled stale in coverage.

## Limitations

- No OCR: scanned images, screenshots, diagrams and difficult table layouts need
  visual/manual review. A low-text detector is a warning, not proof of full text.
- Authenticated/private/embargoed artifacts are not bypassed. HTTP errors,
  dynamic-only pages, retired links and oversized archives may prevent inspection.
- ZIP is supported; tar/7z/VM/container images and arbitrary binaries are not.
- Only selected discovery-related links are followed, not the entire web or every
  GitHub issue. `--include-reference-links` also considers early-page platform
  citations but adds irrelevant subjects; attribution still needs checking.
- No overall completeness guarantee or independent verification of every vendor
  response. The coverage ledger and review states are part of the result.

## Tests

```powershell
python -m unittest discover -s .\discovery-stats-tools -v
```
