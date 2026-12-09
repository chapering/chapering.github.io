import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path
from artifact_sources import DEFAULT_BIB, URL_FIELDS, read_bib, source_id, repo_url, linked_urls
from incremental import VERSION, fingerprint, write_if_changed, json_text, refresh_reason


BIB = DEFAULT_BIB
OUT = "artifact_stats.json"
UA = "Mozilla/5.0 artifact-stats-script/1.0"
LAST_HOST_CALL = defaultdict(float)
ALT_URL_FIELDS = ["url_figshare", "url_fighsare", "url_backup", "url_project", "url_docker"]
REPO_URL_FIELDS = ["url_repository", *[f"url_repo{i}" for i in range(2, 11)]]
STAT_URL_FIELDS = URL_FIELDS
IDENTITY_BY = "url_code"
OWNER = "baltsers"
REPO_CACHE = None
GITHUB_MODE = "public-api"
HTTP_CACHE = {}
CACHE_PATH = None
CACHE_SECONDS = 21600
BLOCKED_HOSTS = set()
GITHUB_METADATA = {}
GITHUB_CALLS = 0
REQUEST_FAILURES = 0
REFRESH_SECONDS = 86400
CHANGED_ONLY = False
FORCE_REFRESH = False
RUN_SUMMARY = {}
RUN_ENTRIES = {}


def save_cache():
    if CACHE_PATH:
        write_if_changed(CACHE_PATH,json.dumps(HTTP_CACHE))


def log(message):
    print(message, flush=True)


def request_json(url, method="GET", body=None):
    global GITHUB_CALLS, REQUEST_FAILURES
    host = urllib.parse.urlparse(url).netloc
    old = HTTP_CACHE.get(url)
    if old and time.time()-old.get('time',0) < CACHE_SECONDS:
        return old['data']
    budget = 4000 if os.environ.get('GITHUB_TOKEN') else 45
    if host in BLOCKED_HOSTS or (host == 'api.github.com' and GITHUB_CALLS >= budget):
        REQUEST_FAILURES += 1
        if old:
            return old['data']
        raise RuntimeError(f'{host} refresh paused; retaining available cached counters')
    if host == "api.bitbucket.org":
        elapsed = time.time() - LAST_HOST_CALL[host]
        if elapsed < 3:
            time.sleep(3 - elapsed)
    data = None
    headers = {"User-Agent": UA, "Accept": "application/json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and host in {"api.github.com", "github.com"}:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    if host == 'api.github.com':
        GITHUB_CALLS += 1
    for attempt in range(1):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                LAST_HOST_CALL[host] = time.time()
                payload = json.loads(resp.read().decode("utf-8"))
                HTTP_CACHE[url] = {'time':time.time(), 'data':payload}
                save_cache()
                return payload
        except urllib.error.HTTPError as e:
            REQUEST_FAILURES += 1
            LAST_HOST_CALL[host] = time.time()
            if e.code == 429 or (e.code == 403 and host == 'api.github.com'):
                BLOCKED_HOSTS.add(host)
                log(f'  {host} throttled refresh; further calls paused, cached values retained.')
            if old:
                return old['data']
            raise
        except (urllib.error.URLError, TimeoutError):
            REQUEST_FAILURES += 1
            if old:
                return old['data']
            raise


def extract_field(block, name):
    m = re.search(r"(?im)^\s*" + re.escape(name) + r"\s*=\s*", block)
    if not m:
        return None
    i = m.end()
    while i < len(block) and block[i].isspace():
        i += 1
    if i >= len(block):
        return None
    if block[i] == "{":
        depth = 0
        start = i + 1
        for j in range(i, len(block)):
            if block[j] == "{":
                depth += 1
            elif block[j] == "}":
                depth -= 1
                if depth == 0:
                    return block[start:j].strip()
    if block[i] == '"':
        j = i + 1
        while j < len(block) and block[j] != '"':
            j += 1
        return block[i + 1 : j].strip()
    j = i
    while j < len(block) and block[j] not in ",\n":
        j += 1
    return block[i:j].strip()


def parse_bib(path):
    text = read_bib(path)
    text = re.sub(r'(?m)(?<!\\)%[^\n]*', '', text)
    starts = [m.start() for m in re.finditer(r"@\w+\s*\{", text)]
    starts.append(len(text))
    rows = []
    for i in range(len(starts) - 1):
        block = text[starts[i] : starts[i + 1]]
        key = re.search(r"@\w+\s*\{\s*([^,]+),", block, re.S)
        row = {"key": key.group(1) if key else None}
        row['_entry_fingerprint'] = fingerprint(re.sub(r'\s+',' ',block).strip())
        for field in ["title", "year", "booktitle", "journal", "note", *STAT_URL_FIELDS, "doi"]:
            row[field] = extract_field(block, field)
        if any(row.get(field) for field in STAT_URL_FIELDS):
            row["title"] = re.sub(r"\s+", " ", re.sub(r"[{}]", "", row.get("title") or "")).strip()
            row["venue"] = re.sub(r"\s+", " ", re.sub(r"[{}]", "", row.get("booktitle") or row.get("journal") or "")).strip()
            rows.append(row)
    return rows


def artifact_urls(row):
    return list(linked_urls(row))


def load_valid_repos(path):
    if not path:
        return None
    try:
        repos = json.load(open(path, encoding="utf-8"))
    except FileNotFoundError:
        return None
    return {r.get("full_name", "").lower() for r in repos if r.get("full_name")}


def parse_github_repo(url):
    if not url:
        return None
    u = urllib.parse.urlparse(url.strip().removesuffix(".git").rstrip("/"))
    if u.netloc.lower() != "github.com":
        return None
    parts = u.path.strip("/").split("/")
    if len(parts) < 2:
        return None
    return f"{parts[0]}/{parts[1].removesuffix('.git')}"


def row_matches_identity(row, valid_repos):
    if IDENTITY_BY == 'url_code':
        return repo_url(row.get('url_code') or '') is not None
    if IDENTITY_BY == "url_project":
        return bool(row.get("url_project"))
    repo = parse_github_repo(row.get("url_repository"))
    if not repo:
        return False
    if repo.split("/", 1)[0].lower() != OWNER.lower():
        return False
    if valid_repos is not None and repo.lower() not in valid_repos:
        return False
    return True


def classify(url):
    kind, ident = source_id(url)
    if kind != 'other':
        return kind, ident
    u = urllib.parse.urlparse(url)
    host = u.netloc.lower()
    path = u.path.strip("/")
    if host == "github.com":
        parts = path.split("/")
        if len(parts) >= 2:
            repo = parts[1].removesuffix(".git")
            return "github", f"{parts[0]}/{repo}"
    if host == "bitbucket.org":
        parts = path.split("/")
        if len(parts) >= 2:
            return "bitbucket", f"{parts[0]}/{parts[1]}"
    if "zenodo.org" in host:
        m = re.search(r"/(?:record|records)/(\d+)", u.path)
        if m:
            return "zenodo", m.group(1)
    if "figshare.com" in host:
        return "figshare-share", path
    if "4open.science" in host:
        return "4open", path
    if host == "chapering.github.io":
        return "project-page", path.rstrip("/")
    if "sites.google.com" in host:
        return "google-sites", path
    if host == "dx.doi.org" or host == "doi.org":
        return "doi", path
    return "other", host + "/" + path


def pages(url):
    rows = []
    page = 1
    while True:
        data = request_json(url + ('&' if '?' in url else '?') + f'per_page=100&page={page}')
        rows.extend(data)
        if len(data) < 100:
            return rows
        page += 1


def github_stats(repo):
    base = f"https://api.github.com/repos/{repo}"
    meta = GITHUB_METADATA.get(repo.lower()) or request_json(base)
    stats = {
        "platform": "GitHub",
        "artifact": f"https://github.com/{repo}",
        "views": "N/A",
        "downloads": "N/A",
        "stars": meta.get("stargazers_count"),
        "watchers": meta.get("subscribers_count"),
        "forks": meta.get("forks_count"),
        "open_issues": None,
        "open_prs": None,
        "notes": "",
    }
    # GitHub traffic views are auth-only; public release asset downloads are available.
    try:
        releases = pages(base + '/releases')
        stats["downloads"] = sum(
            asset.get("download_count", 0)
            for rel in releases
            for asset in rel.get("assets", [])
        )
    except Exception:
        stats["downloads"] = "N/A"
    try:
        stats['open_prs'] = len(pages(base+'/pulls?state=open'))
        stats['open_issues'] = max(0,meta['open_issues_count']-stats['open_prs'])
    except Exception:
        stats['open_prs'] = 'N/A'
    return stats


def figshare_stats(article):
    stats = unavailable('Figshare', article, f'https://figshare.com/articles/dataset/_/{article}')
    stats['notes'] = ''
    for metric in ('views','downloads'):
        data = request_json(f'https://stats.figshare.com/total/{metric}/article/{article}')
        stats[metric] = data.get('totals','N/A')
    return stats


def bitbucket_stats(repo):
    base = f"https://api.bitbucket.org/2.0/repositories/{repo}"
    meta = request_json(base)
    stats = {
        "platform": "Bitbucket",
        "artifact": meta.get("links", {}).get("html", {}).get("href", f"https://bitbucket.org/{repo}"),
        "views": "N/A",
        "downloads": "N/A",
        "stars": "N/A",
        "watchers": None,
        "forks": None,
        "open_issues": "N/A",
        "open_prs": None,
        "notes": "stars unavailable; Bitbucket exposes watchers",
    }
    for name, endpoint in [("watchers", "watchers"), ("forks", "forks")]:
        try:
            data = request_json(f"{base}/{endpoint}?pagelen=1")
            stats[name] = data.get("size")
        except Exception:
            stats[name] = "N/A"
    try:
        data = request_json(f"{base}/pullrequests?state=OPEN&pagelen=1")
        stats["open_prs"] = data.get("size")
    except Exception:
        stats["open_prs"] = "N/A"
    if meta.get("has_issues"):
        try:
            data = request_json(f"{base}/issues?state=new&state=open&state=on%20hold&pagelen=1")
            stats["open_issues"] = data.get("size")
        except urllib.error.HTTPError as e:
            stats["open_issues"] = f"N/A ({e.code})"
    return stats


def zenodo_stats(record):
    data = request_json(f"https://zenodo.org/api/records/{record}")
    s = data.get("stats", {})
    return {
        "platform": "Zenodo",
        "artifact": data.get("links", {}).get("self_html", f"https://zenodo.org/records/{record}"),
        "views": s.get("views"),
        "downloads": s.get("downloads"),
        "stars": "N/A",
        "watchers": "N/A",
        "forks": "N/A",
        "open_issues": "N/A",
        "open_prs": "N/A",
        "notes": f"unique views {s.get('unique_views')}; unique downloads {s.get('unique_downloads')}",
    }


def unavailable(kind, ident, url):
    notes = {
        "figshare-share": "private/share URL; metrics not exposed by public API here; page fetch returns AWS WAF challenge",
        "4open": "anonymous artifact page behind Cloudflare challenge; no public repo counters found",
        "project-page": "GitHub Pages project page; no public view/download counters",
        "google-sites": "Google Sites project page; no public counters available",
        "doi": "publisher DOI page, not an artifact counter source",
        "other": "no public counter source identified",
    }.get(kind, "no public counter source identified")
    return {
        "platform": kind,
        "artifact": url,
        "views": "N/A",
        "downloads": "N/A",
        "stars": "N/A",
        "watchers": "N/A",
        "forks": "N/A",
        "open_issues": "N/A",
        "open_prs": "N/A",
        "notes": notes,
    }


def github_skipped(repo):
    return {
        "platform": "GitHub",
        "artifact": f"https://github.com/{repo}",
        "views": "N/A",
        "downloads": "N/A",
        "stars": "N/A",
        "watchers": "N/A",
        "forks": "N/A",
        "open_issues": "N/A",
        "open_prs": "N/A",
        "notes": "GitHub API stats skipped to avoid rate limits; central repository stats come from the fetched repo cache.",
    }


def mark_source(stats, previous, now, success=False, skipped=False):
    old = (previous or {}).get('_source_meta',{})
    stats['_source_meta'] = {
        'version':VERSION, 'last_attempt':now,
        'last_success':now if success else old.get('last_success',0),
        'mode':'skip' if skipped else 'public-api',
        'retry_after':0 if success or skipped else now+3600,
    }
    return stats


def collect():
    global RUN_SUMMARY, RUN_ENTRIES
    valid_repos = load_valid_repos(REPO_CACHE)
    all_papers = parse_bib(BIB)
    papers = [p for p in all_papers if row_matches_identity(p, valid_repos)]
    cache = {}
    previous = {}
    if Path(OUT).exists():
        previous = json.loads(Path(OUT).read_text(encoding='utf-8-sig'))
        for row in previous.get('rows',[]):
            cache[classify(row.get('project_link') or row.get('artifact') or '')] = row
    previous_cache = cache
    cache = {}
    errors = {}
    unique_keys = []
    seen_keys = set()
    for p in papers:
        for source_field, url in artifact_urls(p):
            kind, ident = classify(url)
            cache_key = (kind, ident)
            if cache_key not in seen_keys:
                seen_keys.add(cache_key)
                unique_keys.append((cache_key, source_field, url))

    now = time.time()
    RUN_ENTRIES = {p['key']:p['_entry_fingerprint'] for p in papers}
    old_entries = previous.get('_entries',{})
    added = RUN_ENTRIES.keys()-old_entries.keys()
    changed = {key for key in RUN_ENTRIES.keys() & old_entries.keys() if RUN_ENTRIES[key] != old_entries[key]}
    removed = old_entries.keys()-RUN_ENTRIES.keys()
    selected = []
    reasons = defaultdict(int)
    for item in unique_keys:
        cache_key,source_field,url = item
        reason = refresh_reason(previous_cache.get(cache_key), now, REFRESH_SECONDS,
                                CHANGED_ONLY, FORCE_REFRESH, GITHUB_MODE)
        if reason:
            selected.append(item)
            reasons[reason] += 1
        else:
            cache[cache_key] = dict(previous_cache[cache_key])
    RUN_SUMMARY = {'papers_added':len(added),'papers_changed':len(changed),'papers_removed':len(removed),
                   'sources_total':len(unique_keys),'sources_reused':len(cache),
                   'sources_selected':len(selected),'reasons':dict(reasons)}
    errors = {str(key):previous['errors'][str(key)] for key in cache
              if str(key) in previous.get('errors',{})}
    log(f"BibTeX changes: {len(added)} added, {len(changed)} changed, {len(removed)} removed papers.")
    log(f"Incremental plan: {len(cache)} sources reused; {len(selected)} sources to check ({dict(reasons)}).")
    skipped_papers = len(all_papers) - len(papers)
    skipped_github = sum(1 for cache_key, _, _ in selected if cache_key[0] == "github" and GITHUB_MODE == "skip")
    fetched_keys = len(selected) - skipped_github
    log(
        f"Found {len(papers)} papers matching {IDENTITY_BY}"
        f" ({skipped_papers} skipped) and {len(unique_keys)} unique artifact URLs."
    )
    if skipped_github:
        log(f"Skipping {skipped_github} GitHub URL(s) during stat collection to avoid API rate limits; fetching {fetched_keys} non-GitHub URL(s).")
    if GITHUB_MODE != 'skip':
        owner_counts = defaultdict(int)
        for (kind,ident),_,_ in selected:
            if kind == 'github':
                owner_counts[ident.split('/')[0]] += 1
        owners = sorted(owner for owner,count in owner_counts.items() if count >= 3)
        for owner in owners:
            if 'api.github.com' in BLOCKED_HOSTS:
                break
            try:
                log(f'Fetching GitHub metadata in bulk for {owner}...')
                for meta in pages(f'https://api.github.com/users/{owner}/repos'):
                    GITHUB_METADATA[meta['full_name'].lower()] = meta
            except Exception as exc:
                log(f'  Metadata refresh unavailable: {exc}')
    completed = 0
    for cache_key, source_field, url in selected:
        kind, ident = cache_key
        if cache_key in cache:
            continue
        completed += 1
        log(f"[{completed}/{len(selected)}] {source_field} {kind}: {ident}")
        if kind == "github" and GITHUB_MODE == "skip":
            cache[cache_key] = dict(previous_cache.get(cache_key) or github_skipped(ident))
            mark_source(cache[cache_key],previous_cache.get(cache_key),now,skipped=True)
            log("  skipped")
            continue
        host = 'api.github.com' if kind == 'github' else 'api.bitbucket.org' if kind == 'bitbucket' else ''
        if host in BLOCKED_HOSTS:
            cache[cache_key] = dict(previous_cache.get(cache_key) or unavailable(kind,ident,url))
            cache[cache_key]['notes'] = f'{host} rate-limited; refresh paused, cached counters retained when available'
            mark_source(cache[cache_key],previous_cache.get(cache_key),now)
            log('  cached / unavailable (provider refresh paused)')
            continue
        try:
            failures_before = REQUEST_FAILURES
            if kind == "github":
                cache[cache_key] = github_stats(ident)
            elif kind == "bitbucket":
                cache[cache_key] = bitbucket_stats(ident)
            elif kind == "zenodo":
                cache[cache_key] = zenodo_stats(ident)
            elif kind == 'figshare':
                cache[cache_key] = figshare_stats(ident)
            else:
                cache[cache_key] = unavailable(kind, ident, url)
            old = previous_cache.get(cache_key,{})
            for metric in ('views','downloads','stars','forks','watchers','open_issues','open_prs'):
                if cache[cache_key].get(metric) in (None,'N/A') and isinstance(old.get(metric),int):
                    cache[cache_key][metric] = old[metric]
            mark_source(cache[cache_key],old,now,success=REQUEST_FAILURES == failures_before)
            log(f"  done")
        except Exception as e:
            errors[str(cache_key)] = repr(e)
            cache[cache_key] = dict(previous_cache.get(cache_key) or unavailable(kind, ident, url))
            cache[cache_key]["notes"] = "fetch error: " + repr(e)
            if isinstance(e,urllib.error.HTTPError) and e.code == 404 and kind in ('github','bitbucket'):
                cache[cache_key]['invalid'] = True
            mark_source(cache[cache_key],previous_cache.get(cache_key),now)
            log(f"  failed: {repr(e)}")

    out = []
    for p in papers:
        for source_field, url in artifact_urls(p):
            kind, ident = classify(url)
            s = dict(cache[(kind, ident)])
            s.update({
                "year": p.get("year"),
                "paper": p.get("title"),
                "key": p.get("key"),
                "source_field": source_field,
                "project_link": url,
            })
            out.append(s)
    return out, errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("bib", nargs="?", default=BIB)
    parser.add_argument("out", nargs="?", default=OUT)
    parser.add_argument("--identity-by", choices=["url_code", "url_repository", "url_project"], default=IDENTITY_BY)
    parser.add_argument("--owner", default=OWNER)
    parser.add_argument("--repo-cache", default=None)
    parser.add_argument('--source-cache', default=None, help='Save the fetched BibTeX snapshot for the table builder')
    parser.add_argument('--http-cache', default='artifact_http_cache.json')
    parser.add_argument('--cache-hours', type=float, default=6)
    parser.add_argument('--refresh-hours', type=float, default=24, help='Recheck unchanged source counters after this many hours')
    parser.add_argument('--changed-only', action='store_true', help='Reuse successful unchanged sources regardless of age')
    parser.add_argument('--force-refresh', action='store_true', help='Check all sources and bypass fresh HTTP cache entries')
    parser.add_argument(
        "--github-mode",
        choices=["skip", "public-api"],
        default=GITHUB_MODE,
        help="Collect GitHub counters with a persistent cache and a bounded request budget.",
    )
    args = parser.parse_args()
    BIB = args.bib
    OUT = args.out
    IDENTITY_BY = args.identity_by
    OWNER = args.owner
    REPO_CACHE = args.repo_cache
    GITHUB_MODE = args.github_mode
    CACHE_PATH = args.http_cache
    CACHE_SECONDS = max(0,args.cache_hours)*3600
    REFRESH_SECONDS = max(0,args.refresh_hours)*3600
    CHANGED_ONLY = args.changed_only
    FORCE_REFRESH = args.force_refresh
    if FORCE_REFRESH:
        CACHE_SECONDS = 0
    if Path(CACHE_PATH).exists():
        HTTP_CACHE = json.loads(Path(CACHE_PATH).read_text(encoding='utf-8-sig'))
    source = BIB
    if args.source_cache:
        snapshot = read_bib(BIB)
        write_if_changed(args.source_cache,snapshot)
        BIB = args.source_cache
    rows, errors = collect()
    write_if_changed(OUT,json_text({'rows':rows,'errors':errors,'source':source,
                                  '_entries':RUN_ENTRIES}))
    print(json.dumps({'count':len(rows),'errors':errors,'incremental':RUN_SUMMARY},indent=2))
