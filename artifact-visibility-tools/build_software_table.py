import base64
import argparse
import hashlib
import html
import json
import re
from pathlib import Path
from collections import Counter
from urllib.parse import urlparse
from artifact_sources import DEFAULT_BIB, URL_FIELDS, read_bib, build_code_artifacts, source_id
from incremental import write_if_changed
from artifact_audit import audit_index


START = "<!-- BEGIN AUTO-GENERATED ARTIFACT TABLE -->"
END = "<!-- END AUTO-GENERATED ARTIFACT TABLE -->"
BADGE_CATEGORIES = ['Available', 'Functional', 'Reusable', 'Reproduced', 'Replicated']

CANONICAL_GITHUB_REPOS = {
    "Daybreak2019/PCA": "awen-li/PCA",
}

CENTRAL_REPO_ALIASES = {
    "baltsers/PyRTFuzz-demo": "baltsers/PyRTFuzz",
}

KNOWN_GITHUB_ALTERNATIVES = {
    "baltsers/PyRTFuzz": ["awen-li/PyRTFuzz"],
    "baltsers/polycruise": ["awen-li/PolyCruise"],
    "baltsers/PolyFuzz": ["awen-li/PolyFuzz"],
    "baltsers/PCA-tool": ["awen-li/PCA"],
    "baltsers/PolyFax": ["awen-li/PolyFax"],
}

KNOWN_FALLBACK_GITHUB_ARTIFACTS = {
    "VerLog: Enhancing Release Note Generation for Android Apps using Large Language Models": {
        "name": "Verlog",
        "full_name": "baltsers/Verlog",
        "html_url": "https://github.com/baltsers/Verlog",
        "description": "Artifact for: VerLog: Enhancing Release Note Generation for Android Apps using Large Language Models",
        "stars": 0,
        "forks": 0,
        "watchers": 0,
        "issues": 0,
    },
    "PolyCruise: A Cross-Language Dynamic Information Flow Analysis": {
        "name": "PolyCruise",
        "full_name": "baltsers/polycruise",
        "html_url": "https://github.com/baltsers/polycruise",
        "description": "Artifact for: PolyCruise: A Cross-Language Dynamic Information Flow Analysis",
        "stars": 0,
        "forks": 0,
        "watchers": 0,
        "issues": 0,
    },
}

KNOWN_GITHUB_STATS = {
    "awen-li/PyRTFuzz": {"stars": 19, "watchers": 5, "forks": 2, "open_issues": 0, "open_prs": 0, "downloads": 0},
    "awen-li/PolyCruise": {"stars": 30, "watchers": 2, "forks": 5, "open_issues": 0, "open_prs": 2, "downloads": 0},
    "awen-li/PolyFuzz": {"stars": 27, "watchers": 3, "forks": 3, "open_issues": 1, "open_prs": 0, "downloads": 0},
    "awen-li/PCA": {"stars": 20, "watchers": 1, "forks": 7, "open_issues": 1, "open_prs": 0, "downloads": 0},
    "awen-li/PolyFax": {"stars": 1, "watchers": 1, "forks": 0, "open_issues": 0, "open_prs": 0, "downloads": 0},
}

ALT_URL_FIELDS = [field for field in URL_FIELDS if field not in ('url_code','url_repository')]
REPO_ALT_FIELDS = [f"url_repo{i}" for i in range(2, 11)]
BIB_URL_FIELDS = list(dict.fromkeys(URL_FIELDS))


def clean_tex(value):
    if not value:
        return ""
    value = value.replace("\\`{e}", "è").replace("\\'{e}", "é")
    value = re.sub(r"\\[{}]", "", value)
    value = re.sub(r"[{}]", "", value)
    value = value.replace("$^2$", "2")
    return re.sub(r"\s+", " ", value).strip()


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


def parse_bib(path, include_unlinked=False, text=None):
    text = read_bib(path) if text is None else text
    text = re.sub(r'(?m)(?<!\\)%[^\n]*', '', text)
    starts = [m.start() for m in re.finditer(r"@\w+\s*\{", text)]
    starts.append(len(text))
    rows = []
    for i in range(len(starts) - 1):
        block = text[starts[i] : starts[i + 1]]
        key = re.search(r"@\w+\s*\{\s*([^,]+),", block, re.S)
        row = {"key": key.group(1) if key else None}
        for field in [
            "title",
            "author",
            "year",
            "booktitle",
            "journal",
            *BIB_URL_FIELDS,
            "doi",
            "note",
        ]:
            row[field] = clean_tex(extract_field(block, field))
        if include_unlinked or any(row.get(field) for field in BIB_URL_FIELDS):
            rows.append(row)
    return rows


def normalize_url(url):
    if not url:
        return ""
    u = url.strip().removesuffix(".git").rstrip("/")
    u = re.sub(r"/overview$", "", u)
    u = re.sub(r"/src/master$", "", u)
    return u


def artifact_key(url):
    u = normalize_url(url)
    # Canonicalize known equivalent URLs by repository/homepage.
    replacements = {
        "https://bitbucket.org/wsucailab/iterative-taint-analysis/src/v1.0-Evotaint": "https://bitbucket.org/wsucailab/iterative-taint-analysis",
        "https://bitbucket.org/wsucailab/d2abs": "https://bitbucket.org/wsucailab/d2abs",
        "https://bitbucket.org/wsucailab/d2abs/src/master": "https://bitbucket.org/wsucailab/d2abs",
        "https://github.com/Daybreak2019/PCA": "https://github.com/awen-li/PCA",
        "https://bitbucket.org/wsucailab/icc-visualizer-with-graphstream/src/master": "https://bitbucket.org/wsucailab/icc-visualizer-with-graphstream",
    }
    return replacements.get(u, u)


def venue_abbrev(row):
    venue = row.get("booktitle") or row.get("journal") or ""
    if not venue:
        return ""
    known = [
        ("Foundations of Software Engineering", "ACM FSE"),
        ("International Conference on Software Engineering", "IEEE/ACM ICSE"),
        ("Symposium on Software Testing and Analysis", "ACM ISSTA"),
        ("IEEE Symposium on Security and Privacy", "IEEE S&P"),
        ("USENIX Security", "USENIX Security"),
        ("Computer and Communications Security", "ACM CCS"),
        ("The Web Conference", "WWW"),
        ("Network and Distributed System Security Symposium", "NDSS"),
        ("Software Analysis, Evolution, and Reengineering", "SANER"),
        ("Mobile Software Engineering and Systems", "MobileSoft"),
        ("Software Security and Reliability", "SERE"),
        ("Source Code Analysis and Manipulation", "SCAM"),
        ("Software Quality, Reliability, and Security", "QRS"),
        ("International Symposium on Visual Computing", "ISVC"),
        ("Software Engineering for Adaptive and Self-Managing Systems", "SEAMS"),
        ("Mining Software Repositories", "MSR"),
        ("Software Engineering in Society", "ICSE-SEIS"),
        ("Transactions on Software Engineering and Methodology", "ACM TOSEM"),
        ("ACM Computing Surveys", "ACM CSUR"),
        ("IEEE Transactions on Software Engineering", "IEEE TSE"),
        ("IEEE Transactions on Information Forensics and Security", "IEEE TIFS"),
        ("IEEE Transactions on Dependable and Secure Computing", "IEEE TDSC"),
        ("Journal of Systems and Software", "JSS"),
        ("IEEE Transactions on Reliability", "IEEE TR"),
        ("Information and Software Technology", "IST"),
        ("IEEE Transactions on Mobile Computing", "IEEE TMC"),
        ("IEEE Transactions on Parallel and Distributed Systems", "IEEE TPDS"),
        ("IEEE Transactions on Visualization and Computer Graphics", "IEEE TVCG"),
        ("International Journal of Image and Graphics", "IJIG"),
        ("Journal of Computer Science and Technology", "JCST"),
    ]
    for needle, abbr in known:
        if needle.lower() in venue.lower():
            return abbr
    m = re.search(r"\(([^()]{2,40})\)", venue)
    return m.group(1) if m else venue


def paper_info(row):
    authors = clean_tex(row.get("author", "")).replace(" and ", ", ")
    title = row.get("title", "")
    venue = venue_abbrev(row)
    year = row.get("year", "")
    doi = row.get("doi", "")
    text = f"{authors}. \"{title}.\" {venue}, {year}."
    if doi:
        text += f" doi:{doi}"
    return text


def badges(row):
    note = row.get("note", "")
    return [b for b in BADGE_CATEGORIES
            if re.search(r'\b'+b+r'\b', note, re.I)]


def load_baltsers(path):
    if not Path(path).exists():
        return []
    repos = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    out = []
    for repo in repos:
        desc = clean_tex(repo.get("description") or "")
        out.append(
            {
                "name": repo["name"],
                "full_name": repo["full_name"],
                "html_url": repo["html_url"],
                "description": desc,
                "stars": repo.get("stargazers_count", 0),
                "forks": repo.get("forks_count", 0),
                "watchers": repo.get("watchers_count", 0),
                "issues": repo.get("open_issues_count", 0),
            }
        )
    return out


def find_central_repo(row, repos):
    title = row["title"].lower()
    exact = [r for r in repos if title and title in r["description"].lower()]
    if exact:
        return exact[0]
    artifact_name = clean_tex(row.get("title", "")).split(":", 1)[0].strip().lower()
    if artifact_name:
        by_name = [
            r
            for r in repos
            if r["name"].lower() == artifact_name
            or r["full_name"].lower() == f"baltsers/{artifact_name}"
        ]
        if by_name:
            return by_name[0]
    return None


def parse_platform(url):
    kind, _ = source_id(url)
    known_platform = {
        'zenodo': 'Zenodo', 'figshare': 'Figshare', 'figshare-share': 'Figshare',
        'github': 'GitHub', 'bitbucket': 'BitBucket',
    }.get(kind)
    if known_platform:
        return known_platform
    host = urlparse(url).netloc.lower()
    if host == 'sourceforge.net' or host.endswith('.sourceforge.net'):
        return 'Sourceforge'
    if "figshare.com" in host:
        return "Figshare"
    if "zenodo.org" in host:
        return "Zenodo"
    if "hub.docker.com" in host:
        return "Docker Hub"
    if "github.com" in host:
        return "GitHub"
    if "bitbucket.org" in host:
        return "BitBucket"
    if "chapering.github.io" in host:
        return "Project page"
    if "sites.google.com" in host:
        return "Google Sites"
    if "doi.org" in host:
        return "DOI"
    return host or "Artifact"


def parse_github_repo(url):
    m = re.match(r"https://github\.com/([^/]+)/([^/#?]+)", normalize_url(url))
    if not m:
        return None
    return canonical_github_repo(f"{m.group(1)}/{m.group(2)}")


def canonical_github_repo(repo):
    return CANONICAL_GITHUB_REPOS.get(repo, repo)


def merge_metric(current, value):
    if value in (None, "N/A", ""):
        return current
    if current in (None, "N/A", ""):
        return value
    try:
        return max(int(current), int(value))
    except (TypeError, ValueError):
        return current


def numeric_metric(value):
    if value in (None, "N/A", ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def add_source_metric(stats, field, value):
    value = numeric_metric(value)
    if value is None:
        return
    stats[field] = max(int(stats.get(field, 0) or 0), value)


def build_artifacts(bib_rows, stats_rows, repos, identity_field="url_code"):
    if identity_field == 'url_code':
        return build_code_artifacts(bib_rows, stats_rows, repos, paper_info, badges, parse_platform)
    repos_by_full_name = {r["full_name"]: r for r in repos}
    repos_by_full_name_lower = {r["full_name"].lower(): r for r in repos}
    artifacts = {}

    def fallback_match(row):
        return KNOWN_FALLBACK_GITHUB_ARTIFACTS.get(row["title"])

    def add_github_repo(art, repo_full_name, url=None, as_alternative=True):
        repo_full_name = canonical_github_repo(repo_full_name)
        if repo_full_name not in art["githubRepos"]:
            art["githubRepos"].append(repo_full_name)
        url = url or f"https://github.com/{repo_full_name}"
        if as_alternative and url.rstrip("/") != art["centralUrl"].rstrip("/"):
            art["alternativeArtifacts"][url] = "GitHub"

    def ensure_artifact(chosen_repo):
        canonical_name = CENTRAL_REPO_ALIASES.get(chosen_repo["full_name"], chosen_repo["full_name"])
        repo = repos_by_full_name.get(canonical_name, chosen_repo)
        key = repo["full_name"]
        if key not in artifacts:
            central_github_repo = parse_github_repo(repo["html_url"])
            artifact_name = repo["full_name"].split("/", 1)[-1]
            artifacts[key] = {
                "id": re.sub(r"[^a-z0-9]+", "-", artifact_name.lower()).strip("-"),
                "name": artifact_name,
                "centralRepo": repo["full_name"],
                "githubRepos": [central_github_repo or repo["full_name"]] if central_github_repo else [],
                "centralUrl": repo["html_url"],
                "cached": {
                    "views": "N/A",
                    "downloads": "N/A",
                    "stars": repo["stars"],
                    "forks": repo["forks"],
                    "watchers": repo.get("watchers", 0),
                    "open_issues": repo.get("issues", 0),
                    "open_prs": "N/A",
                },
                "alternativeArtifacts": {},
                "badges": [],
                "papers": [],
            }
        return artifacts[key]

    def add_url_to_artifact(art, url):
        url = normalize_url(url)
        if not url:
            return
        gh_url = parse_github_repo(url)
        if gh_url:
            url = f"https://github.com/{gh_url}"
        if url and url.rstrip("/") != art["centralUrl"].rstrip("/"):
            art["alternativeArtifacts"][url] = parse_platform(url)
        if gh_url and gh_url not in art["githubRepos"]:
            add_github_repo(art, gh_url, f"https://github.com/{gh_url}")

    def add_row_to_artifact(row, chosen_repo):
        art = ensure_artifact(chosen_repo)
        if chosen_repo["full_name"] != art["centralRepo"]:
            add_github_repo(
                art,
                chosen_repo["full_name"],
                chosen_repo["html_url"],
                as_alternative=True,
            )
        for field in [*REPO_ALT_FIELDS, *ALT_URL_FIELDS]:
            add_url_to_artifact(art, row.get(field))
        for b in badges(row):
            if b not in art["badges"]:
                art["badges"].append(b)
        info = paper_info(row)
        if info not in art["papers"]:
            art["papers"].append(info)
        return art["centralRepo"]

    def repo_from_repository_url(row):
        repo_full_name = parse_github_repo(row.get("url_repository"))
        if not repo_full_name:
            return None
        repo_full_name = CENTRAL_REPO_ALIASES.get(repo_full_name, repo_full_name)
        return repos_by_full_name.get(repo_full_name) or repos_by_full_name_lower.get(repo_full_name.lower())

    def token_stems(text):
        stems = set()
        for token in re.findall(r"[a-z0-9]+", clean_tex(text).lower()):
            if len(token) < 4:
                continue
            for suffix in ["ing", "tion", "ions", "ed", "es", "s"]:
                if token.endswith(suffix) and len(token) > len(suffix) + 3:
                    token = token[: -len(suffix)]
                    break
            stems.add(token[:6])
        return stems

    def best_repo_for_row(row, candidates):
        title = row.get("title", "")
        title_stems = token_stems(title)

        def score(repo):
            desc = repo.get("description", "")
            desc_l = desc.lower()
            repo_l = repo.get("name", "").lower()
            score_value = 0
            if title and title.lower() in desc_l:
                score_value += 100
            if repo_l and repo_l in title.lower():
                score_value += 25
            score_value += len(title_stems & token_stems(desc)) * 3
            score_value += len(title_stems & token_stems(repo_l))
            return score_value

        return sorted(candidates, key=score, reverse=True)[0]

    if identity_field == "url_repository":
        groups = {}
        for row in bib_rows:
            repo = repo_from_repository_url(row)
            if not repo:
                continue
            groups.setdefault(repo["full_name"], {"repo": repo, "rows": []})["rows"].append(row)
        for group in groups.values():
            for row in group["rows"]:
                add_row_to_artifact(row, group["repo"])
    else:
        groups = {}
        for row in bib_rows:
            if row.get("url_project"):
                groups.setdefault(artifact_key(row["url_project"]), []).append(row)

        assigned = {}
        group_candidates = {}
        for group_key, group_rows in groups.items():
            for row in group_rows:
                repo = find_central_repo(row, repos) or fallback_match(row)
                if not repo:
                    continue
                central_repo = add_row_to_artifact(row, repo)
                assigned[row["key"]] = central_repo
                group_candidates.setdefault(group_key, {})
                group_candidates[group_key][central_repo] = repos_by_full_name.get(central_repo, repo)

        for group_key, group_rows in groups.items():
            candidates = list(group_candidates.get(group_key, {}).values())
            if not candidates:
                continue
            for row in group_rows:
                if row["key"] in assigned:
                    continue
                repo = candidates[0] if len(candidates) == 1 else best_repo_for_row(row, candidates)
                assigned[row["key"]] = add_row_to_artifact(row, repo)

    repo_stats = {}
    for repo in repos:
        repo_stats[canonical_github_repo(repo["full_name"])] = {
            "stars": repo.get("stars", 0),
            "forks": repo.get("forks", 0),
            "watchers": repo.get("watchers", 0),
            "open_issues": repo.get("issues", 0),
            "open_prs": "N/A",
            "downloads": 0,
        }
    url_stats = {}
    for row in stats_rows:
        artifact_url = row.get("artifact", "") or row.get("project_link", "")
        repo = parse_github_repo(artifact_url)
        if not repo:
            source = artifact_key(artifact_url)
            existing = url_stats.setdefault(source, {})
            for field in ["views", "downloads", "stars", "watchers", "forks", "open_issues", "open_prs"]:
                add_source_metric(existing, field, row.get(field))
            continue
        existing = repo_stats.setdefault(repo, {})
        for field in ["stars", "watchers", "forks", "open_issues", "open_prs", "downloads"]:
            add_source_metric(existing, field, row.get(field))
    for repo, stats in KNOWN_GITHUB_STATS.items():
        existing = repo_stats.setdefault(repo, {})
        for field, value in stats.items():
            add_source_metric(existing, field, value)

    for art in artifacts.values():
        for repo in KNOWN_GITHUB_ALTERNATIVES.get(art["centralRepo"], []):
            add_github_repo(art, repo, f"https://github.com/{repo}")
        if parse_github_repo(art["centralUrl"]) and not art["centralRepo"].startswith("baltsers/"):
            art["alternativeArtifacts"][art["centralUrl"]] = "GitHub"
        unique_repos = []
        for repo in art["githubRepos"]:
            repo = canonical_github_repo(repo)
            if repo not in unique_repos:
                unique_repos.append(repo)
        art["githubRepos"] = unique_repos
        totals = {}
        for field in ["views", "downloads", "stars", "watchers", "forks", "open_issues", "open_prs"]:
            totals[field] = {"value": 0, "seen": False}
        non_github_totals = {field: {"value": 0, "seen": False} for field in totals}

        for repo in art["githubRepos"]:
            for field, value in repo_stats.get(repo, {}).items():
                value = numeric_metric(value)
                if value is None:
                    continue
                totals.setdefault(field, {"value": 0, "seen": False})
                totals[field]["value"] += value
                totals[field]["seen"] = True

        for url in art["alternativeArtifacts"]:
            if parse_github_repo(url):
                continue
            for field, value in url_stats.get(artifact_key(url), {}).items():
                value = numeric_metric(value)
                if value is None:
                    continue
                totals.setdefault(field, {"value": 0, "seen": False})
                totals[field]["value"] += value
                totals[field]["seen"] = True
                non_github_totals.setdefault(field, {"value": 0, "seen": False})
                non_github_totals[field]["value"] += value
                non_github_totals[field]["seen"] = True

        for field, total in totals.items():
            if total["seen"]:
                art["cached"][field] = total["value"]
        art["cachedNonGithub"] = {
            field: total["value"]
            for field, total in non_github_totals.items()
            if total["seen"]
        }

        # Keep host-level download/view totals, such as Zenodo, instead of
        # replacing them with zero release downloads from GitHub mirrors.
        for field in ["views", "downloads"]:
            host_total = {"value": 0, "seen": False}
            for url in art["alternativeArtifacts"]:
                if parse_github_repo(url):
                    continue
                value = url_stats.get(artifact_key(url), {}).get(field)
                value = numeric_metric(value)
                if value is None:
                    continue
                host_total["value"] += value
                host_total["seen"] = True
            if host_total["seen"]:
                art["cached"][field] = host_total["value"]

        for field in ["stars", "forks", "watchers", "open_issues", "open_prs"]:
            total = 0
            seen_value = False
            for repo in art["githubRepos"]:
                value = repo_stats.get(repo, {}).get(field)
                value = numeric_metric(value)
                if value is None:
                    continue
                total += value
                seen_value = True
            for url in art["alternativeArtifacts"]:
                if parse_github_repo(url):
                    continue
                value = url_stats.get(artifact_key(url), {}).get(field)
                value = numeric_metric(value)
                if value is None:
                    continue
                total += value
                seen_value = True
            if seen_value:
                art["cached"][field] = total
        if art["cached"].get("downloads") in (None, "N/A", ""):
            total = 0
            seen_value = False
            for repo in art["githubRepos"]:
                value = repo_stats.get(repo, {}).get("downloads")
                if value not in (None, "N/A", ""):
                    total += int(value)
                    seen_value = True
            if seen_value:
                art["cached"]["downloads"] = total

    return sorted(artifacts.values(), key=lambda a: a["name"].lower())


def default_sort(artifacts, requested='auto'):
    if requested != 'auto':
        return requested
    return 'downloads' if any((numeric_metric(a['cached'].get('downloads')) or 0) > 0 for a in artifacts) else 'stars'


def render_table(artifacts, sort_by='auto', provenance=None):
    sort_key = default_sort(artifacts, sort_by)
    artifacts = sorted(artifacts, key=lambda a: (
        -(numeric_metric(a['cached'].get(sort_key)) if numeric_metric(a['cached'].get(sort_key)) is not None else -1),
        -(numeric_metric(a['cached'].get('stars')) or 0), a['name'].lower()))
    data = json.dumps(artifacts).replace("</", "<\\/")
    rows = []
    metric_keys = ["views", "downloads", "stars", "forks", "watchers", "open_issues", "open_prs"]

    def total_metric(key):
        total = 0
        seen = False
        for art in artifacts:
            value = numeric_metric(art["cached"].get(key))
            if value is None:
                continue
            total += value
            seen = True
        return total if seen else "N/A"

    totals = {key: total_metric(key) for key in metric_keys}
    badge_counts = Counter(b for art in artifacts for b in set(art['badges']) if b in BADGE_CATEGORIES)
    badge_summary = ''.join(f'<span class="artifact-badge-count">{b}: {badge_counts[b]}</span>' for b in BADGE_CATEGORIES)
    badge_summary += f'<span class="artifact-badge-count">Not recorded: {sum(not art["badges"] for art in artifacts)}</span>'
    for art in artifacts:
        alt_links = []
        label_counts = Counter(art['alternativeArtifacts'].values())
        label_indices = Counter()
        for url, label in sorted(art["alternativeArtifacts"].items(), key=lambda x: (x[1], x[0])):
            label_indices[label] += 1
            display_label = f'{label}{label_indices[label]}' if label_counts[label] > 1 else label
            alt_links.append(f'<a href="{html.escape(url)}">{html.escape(display_label)}</a>')
        badge_html = " ".join(f'<span class="artifact-badge">{html.escape(b)}</span>' for b in art["badges"]) or '<span title="No badge information recorded in the selected bibliography">Not recorded</span>'
        paper_html = "".join(f"<li>{html.escape(p)}</li>" for p in art["papers"])
        rows.append(
            f'''<tr data-artifact-id="{html.escape(art["id"])}">
  <td data-sort="artifact"><a class="artifact-name" href="{html.escape(art["centralUrl"])}">{html.escape(art["name"])}</a></td>
  <td data-sort="badges">{badge_html}</td>
  <td data-sort="alternatives">{", ".join(alt_links) if alt_links else "N/A"}</td>
  <td class="metric" data-sort="views" data-stat="views">{html.escape(str(art["cached"]["views"]))}</td>
  <td class="metric" data-sort="downloads" data-stat="downloads">{html.escape(str(art["cached"]["downloads"]))}</td>
  <td class="metric" data-sort="stars" data-stat="stars">{html.escape(str(art["cached"]["stars"]))}</td>
  <td class="metric" data-sort="forks" data-stat="forks">{html.escape(str(art["cached"]["forks"]))}</td>
  <td class="metric" data-sort="watchers" data-stat="watchers">{html.escape(str(art["cached"].get("watchers", "N/A")))}</td>
  <td class="metric" data-sort="open_issues" data-stat="open_issues">{html.escape(str(art["cached"].get("open_issues", "N/A")))}</td>
  <td class="metric" data-sort="open_prs" data-stat="open_prs">{html.escape(str(art["cached"].get("open_prs", "N/A")))}</td>
  <td data-sort="papers"><ul class="artifact-papers">{paper_html}</ul></td>
</tr>'''
        )

    return f'''{START}
<style>
.artifact-tools-wrap {{ margin-top: 2rem; }}
.artifact-tools-meta {{ color: #5f6671; font-size: 0.9rem; line-height: 1.45; margin-bottom: 0.9rem; }}
.artifact-table-scroll {{ border: 1px solid #d9dee7; border-radius: 8px; box-shadow: 0 8px 22px rgba(20, 35, 55, 0.08); overflow-x: auto; }}
.artifact-tools-table {{ border-collapse: separate; border-spacing: 0; width: 100%; font-size: 0.86rem; background: #fff; }}
.artifact-tools-table th, .artifact-tools-table td {{ border-bottom: 1px solid #e5e9f0; padding: 0.55rem 0.62rem; vertical-align: top; }}
.artifact-tools-table th {{ background: #f6f8fb; color: #253044; font-weight: 700; position: sticky; top: 0; z-index: 1; }}
.artifact-tools-table tbody tr:nth-child(even) {{ background: #fbfcfe; }}
.artifact-tools-table tbody tr:hover {{ background: #f2f7ff; }}
.artifact-tools-table tfoot td {{ background: #eef4fb; border-top: 2px solid #cbd8ea; border-bottom: 0; color: #253044; font-weight: 700; }}
.artifact-tools-table tfoot td:first-child {{ color: #173f6f; }}
.artifact-tools-table td.metric, .artifact-tools-table th.metric {{ text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }}
.artifact-tools-table .artifact-name {{ color: #1f5f9f; font-weight: 700; }}
.artifact-tools-table .artifact-badge {{ display: inline-block; border: 1px solid #b6c6e6; border-radius: 999px; padding: 0.08rem 0.42rem; margin: 0.08rem; font-size: 0.75rem; background: #eef4ff; color: #28446c; }}
.artifact-tools-table .artifact-badge-count {{ display: block; white-space: nowrap; font-size: 0.75rem; line-height: 1.5; }}
.artifact-tools-table .artifact-papers {{ margin: 0; padding-left: 1.1rem; }}
.artifact-tools-table .artifact-papers li {{ margin-bottom: 0.25rem; }}
.artifact-sort-button {{ align-items: center; background: transparent; border: 0; color: inherit; cursor: pointer; display: inline-flex; font: inherit; font-weight: 700; gap: 0.32rem; justify-content: inherit; margin: 0; padding: 0; text-align: inherit; width: 100%; }}
.artifact-sort-button:hover {{ color: #1f5f9f; }}
.artifact-sort-indicator {{ color: #667085; font-size: 0.68rem; min-width: 2.1rem; text-transform: uppercase; }}
.artifact-sort-button[aria-pressed="true"] .artifact-sort-indicator {{ color: #1f5f9f; }}
@media (max-width: 900px) {{ .artifact-table-scroll {{ border-radius: 6px; }} }}
</style>
<div class="artifact-tools-wrap" id="artifact-tools">
<h2>Artifact Index</h2>
<p class="artifact-tools-meta">Counters include the linked repository and alternative artifacts. Unavailable public counters are shown as N/A.</p>
<div class="artifact-table-scroll">
<table class="artifact-tools-table">
  <thead>
    <tr>
      <th scope="col"><button class="artifact-sort-button" type="button" data-sort-key="artifact" data-sort-type="text">Artifact <span class="artifact-sort-indicator"></span></button></th>
      <th scope="col"><button class="artifact-sort-button" type="button" data-sort-key="badges" data-sort-type="text">Badges <span class="artifact-sort-indicator"></span></button></th>
      <th scope="col"><button class="artifact-sort-button" type="button" data-sort-key="alternatives" data-sort-type="text">Alternative artifacts <span class="artifact-sort-indicator"></span></button></th>
      <th scope="col" class="metric"><button class="artifact-sort-button" type="button" data-sort-key="views" data-sort-type="number">#Views <span class="artifact-sort-indicator"></span></button></th>
      <th scope="col" class="metric"><button class="artifact-sort-button" type="button" data-sort-key="downloads" data-sort-type="number">#Downloads <span class="artifact-sort-indicator"></span></button></th>
      <th scope="col" class="metric"><button class="artifact-sort-button" type="button" data-sort-key="stars" data-sort-type="number">#Stars <span class="artifact-sort-indicator"></span></button></th>
      <th scope="col" class="metric"><button class="artifact-sort-button" type="button" data-sort-key="forks" data-sort-type="number">#Forks <span class="artifact-sort-indicator"></span></button></th>
      <th scope="col" class="metric"><button class="artifact-sort-button" type="button" data-sort-key="watchers" data-sort-type="number">#Watchers <span class="artifact-sort-indicator"></span></button></th>
      <th scope="col" class="metric"><button class="artifact-sort-button" type="button" data-sort-key="open_issues" data-sort-type="number">#Open Issues <span class="artifact-sort-indicator"></span></button></th>
      <th scope="col" class="metric"><button class="artifact-sort-button" type="button" data-sort-key="open_prs" data-sort-type="number">#Open PRs <span class="artifact-sort-indicator"></span></button></th>
      <th scope="col"><button class="artifact-sort-button" type="button" data-sort-key="papers" data-sort-type="text">Associated papers <span class="artifact-sort-indicator"></span></button></th>
    </tr>
  </thead>
  <tbody>
{chr(10).join(rows)}
  </tbody>
  <tfoot>
    <tr class="artifact-total-row">
      <td>All artifacts</td>
      <td>{badge_summary}</td>
      <td>All alternative artifacts</td>
      <td class="metric" data-total-stat="views">{html.escape(str(totals["views"]))}</td>
      <td class="metric" data-total-stat="downloads">{html.escape(str(totals["downloads"]))}</td>
      <td class="metric" data-total-stat="stars">{html.escape(str(totals["stars"]))}</td>
      <td class="metric" data-total-stat="forks">{html.escape(str(totals["forks"]))}</td>
      <td class="metric" data-total-stat="watchers">{html.escape(str(totals["watchers"]))}</td>
      <td class="metric" data-total-stat="open_issues">{html.escape(str(totals["open_issues"]))}</td>
      <td class="metric" data-total-stat="open_prs">{html.escape(str(totals["open_prs"]))}</td>
      <td>All associated papers</td>
    </tr>
  </tfoot>
</table>
</div>
</div>
<script>window.LAB_ARTIFACTS = {data};</script>
<script>window.LAB_ARTIFACT_INPUT = {json.dumps(provenance or {}).replace('</', '<' + chr(92) + '/')};</script>
<script>
(function () {{
  const fmt = value => (value === null || value === undefined || value === "" ? "N/A" : String(value));
  const isKnownNumber = value => value !== null && value !== undefined && value !== "" && Number.isFinite(Number(value));
  const sumKnown = values => {{
    const nums = values.filter(isKnownNumber).map(Number);
    return nums.length ? nums.reduce((a, b) => a + b, 0) : "N/A";
  }};
  const sumNumbers = values => sumKnown(values);
  const addNumbers = (a, b) => sumKnown([a, b]);
  const sortState = {{ key: null, type: null, direction: null }};
  const requestedSort = {json.dumps(sort_by)};
  let userSorted = false;
  let sortRefreshTimer = null;

  function sortValue(row, key, type) {{
    const el = row.querySelector('[data-sort="' + key + '"]');
    const raw = el ? el.textContent.trim() : "";
    if (type === "number") {{
      const value = Number(raw.replace(/,/g, ""));
      return {{ known: Number.isFinite(value), value }};
    }}
    return {{ known: true, value: raw.toLowerCase() }};
  }}

  function artifactName(row) {{
    const el = row.querySelector('[data-sort="artifact"]');
    return el ? el.textContent.trim().toLowerCase() : "";
  }}

  function compareRows(a, b, key, type, direction) {{
    const av = sortValue(a, key, type);
    const bv = sortValue(b, key, type);
    if (type === "number") {{
      if (av.known !== bv.known) return av.known ? -1 : 1;
      const delta = av.value - bv.value;
      if (delta !== 0) return direction === "asc" ? delta : -delta;
      if (key === "downloads") {{
        const stars = sortValue(b, "stars", "number").value - sortValue(a, "stars", "number").value;
        if (Number.isFinite(stars) && stars !== 0) return stars;
      }}
      return artifactName(a).localeCompare(artifactName(b));
    }}
    const delta = av.value.localeCompare(bv.value);
    if (delta !== 0) return direction === "asc" ? delta : -delta;
    return artifactName(a).localeCompare(artifactName(b));
  }}

  function updateSortButtons(key, direction) {{
    document.querySelectorAll("#artifact-tools .artifact-sort-button").forEach(button => {{
      const active = button.dataset.sortKey === key;
      button.setAttribute("aria-pressed", active ? "true" : "false");
      const indicator = button.querySelector(".artifact-sort-indicator");
      if (indicator) indicator.textContent = active ? direction : "";
      const th = button.closest("th");
      if (th) th.setAttribute("aria-sort", active ? (direction === "asc" ? "ascending" : "descending") : "none");
    }});
  }}

  function sortTable(key, type, direction) {{
    const tbody = document.querySelector("#artifact-tools tbody");
    if (!tbody) return;
    Array.from(tbody.querySelectorAll("tr"))
      .sort((a, b) => compareRows(a, b, key, type, direction))
      .forEach(row => tbody.appendChild(row));
    sortState.key = key;
    sortState.type = type;
    sortState.direction = direction;
    updateSortButtons(key, direction);
  }}

  function scheduleCurrentSort() {{
    if (!sortState.key) return;
    window.clearTimeout(sortRefreshTimer);
    sortRefreshTimer = window.setTimeout(() => sortTable(sortState.key, sortState.type, sortState.direction), 80);
  }}

  function applyDefaultSort() {{
    if (userSorted) {{ scheduleCurrentSort(); return; }}
    const hasDownloads = Array.from(document.querySelectorAll('#artifact-tools tbody [data-stat="downloads"]'))
      .some(el => Number(el.textContent) > 0);
    sortTable(requestedSort === "auto" ? (hasDownloads ? "downloads" : "stars") : requestedSort, "number", "desc");
  }}

  function updateTotals() {{
    ["views", "downloads", "stars", "forks", "watchers", "open_issues", "open_prs"].forEach(key => {{
      const values = Array.from(document.querySelectorAll('#artifact-tools tbody [data-stat="' + key + '"]'))
        .map(el => Number(el.textContent.trim().replace(/,/g, "")))
        .filter(Number.isFinite);
      const totalEl = document.querySelector('#artifact-tools [data-total-stat="' + key + '"]');
      if (totalEl) totalEl.textContent = values.length ? String(values.reduce((a, b) => a + b, 0)) : "N/A";
    }});
  }}

  function setupSorting() {{
    document.querySelectorAll("#artifact-tools .artifact-sort-button").forEach(button => {{
      button.addEventListener("click", () => {{
        userSorted = true;
        const key = button.dataset.sortKey;
        const type = button.dataset.sortType || "text";
        const sameColumn = sortState.key === key;
        const direction = sameColumn
          ? (sortState.direction === "asc" ? "desc" : "asc")
          : (type === "number" ? "desc" : "asc");
        sortTable(key, type, direction);
      }});
    }});
  }}

  const requests = new Map();
  const blockedHosts = new Set();
  let githubRequests = 0;
  async function getJSON(url) {{
    if (requests.has(url)) return requests.get(url);
    const promise = (async () => {{
      const host = new URL(url).hostname;
      let stored = null;
      try {{ stored = JSON.parse(localStorage.getItem("artifact-api:" + url)); }} catch (_) {{}}
      if (stored && Date.now() - stored.time < 3600000) return stored.data;
      try {{
        if (blockedHosts.has(host) || (host === "api.github.com" && githubRequests >= 40)) throw new Error("Refresh paused");
        if (host === "api.github.com") githubRequests++;
        const res = await fetch(url, {{ headers: {{ "Accept": "application/json" }}, signal: AbortSignal.timeout(15000) }});
        if (res.status === 429 || (res.status === 403 && host === "api.github.com")) blockedHosts.add(host);
        if (!res.ok) throw new Error(res.status + " " + url);
        const data = await res.json();
        try {{ localStorage.setItem("artifact-api:" + url, JSON.stringify({{time:Date.now(), data}})); }} catch (_) {{}}
        return data;
      }} catch (error) {{ if (stored) return stored.data; throw error; }}
    }})();
    requests.set(url, promise);
    return promise;
  }}
  async function pagedJSON(base) {{
    let rows = [];
    for (let page = 1; ; page++) {{
      const batch = await getJSON(base + (base.includes("?") ? "&" : "?") + "per_page=100&page=" + page);
      rows = rows.concat(batch);
      if (batch.length < 100) return rows;
    }}
  }}
  async function githubStats(repo) {{
    const info = await getJSON("https://api.github.com/repos/" + repo);
    let downloads = null;
    try {{
      const releases = await pagedJSON("https://api.github.com/repos/" + repo + "/releases");
      downloads = releases.reduce((total, rel) => total + (rel.assets || []).reduce((n, a) => n + (a.download_count || 0), 0), 0);
    }} catch (_) {{}}
    let openIssues = null;
    let openPRs = null;
    try {{
      const prs = await pagedJSON("https://api.github.com/repos/" + repo + "/pulls?state=open");
      openPRs = prs.length;
      openIssues = Math.max(0, info.open_issues_count - openPRs);
    }} catch (_) {{}}
    return {{ stars: info.stargazers_count, forks: info.forks_count, watchers: info.subscribers_count, open_issues: openIssues, open_prs: openPRs, downloads }};
  }}
  async function zenodoStats(urls) {{
    const ids = (urls || []).map(u => (u.match(/zenodo\\.org\\/(?:record|records)\\/(\\d+)/) || [])[1]).filter(Boolean);
    const rows = await Promise.all(ids.map(async id => {{
      try {{ return (await getJSON("https://zenodo.org/api/records/" + id)).stats || {{}}; }} catch (_) {{ return null; }}
    }}));
    const ok = rows.filter(Boolean);
    return {{ views: sumNumbers(ok.map(r => r.views)), downloads: sumNumbers(ok.map(r => r.downloads)) }};
  }}
  function setCell(id, key, value) {{
    const el = document.querySelector('[data-artifact-id="' + id + '"] [data-stat="' + key + '"]');
    if (el) {{
      el.textContent = fmt(value);
      updateTotals();
    }}
  }}
  function setCellIfKnown(id, key, value) {{
    if (isKnownNumber(value)) setCell(id, key, value);
  }}
  async function refreshSources(artifacts) {{
    const unique = new Map();
    artifacts.forEach(art => art.sources.forEach(source => {{
      const key = source.kind + ":" + source.identifier;
      if (!unique.has(key)) unique.set(key, []);
      unique.get(key).push(source);
    }}));
    const queue = Array.from(unique.values());
    const refresh = async () => {{
      while (queue.length) {{
        const copies = queue.shift(), source = copies[0];
        try {{
          let stats = {{}};
          if (source.kind === "github") stats = await githubStats(source.identifier);
          else if (source.kind === "zenodo") stats = (await getJSON("https://zenodo.org/api/records/" + source.identifier)).stats || {{}};
          else if (source.kind === "figshare") {{
            for (const metric of ["views", "downloads"]) stats[metric] = (await getJSON("https://stats.figshare.com/total/" + metric + "/article/" + source.identifier)).totals;
          }}
          copies.forEach(copy => Object.entries(stats).forEach(([key,value]) => {{ if (isKnownNumber(value)) copy.cached[key] = Number(value); }}));
        }} catch (_) {{}}
      }}
    }};
    await Promise.all([refresh(), refresh()]);
    artifacts.forEach(art => {{
      for (const key of ["views", "downloads", "stars", "forks", "watchers", "open_issues", "open_prs"]) {{
        setCellIfKnown(art.id, key, sumKnown(art.sources.map(source => source.cached[key])));
      }}
    }});
    applyDefaultSort();
  }}
  document.addEventListener("DOMContentLoaded", function () {{
    setupSorting();
    updateTotals();
    applyDefaultSort();
    const artifacts = window.LAB_ARTIFACTS || [];
    if (artifacts.every(artifact => artifact.sources)) {{ refreshSources(artifacts); return; }}
    (window.LAB_ARTIFACTS || []).forEach(async artifact => {{
      try {{
        const repos = artifact.githubRepos || [artifact.centralRepo];
        const [gh, zen] = await Promise.all([
          Promise.all(repos.map(repo => githubStats(repo).catch(() => null))),
          zenodoStats(Object.keys(artifact.alternativeArtifacts || {{}}))
        ]);
        const githubRows = gh.filter(Boolean);
        const allGithubOK = githubRows.length === repos.length;
        const nonGithub = artifact.cachedNonGithub || {{}};
        const ghDownloads = allGithubOK ? sumNumbers(githubRows.map(r => r.downloads)) : "N/A";
        if (allGithubOK) {{
          setCellIfKnown(artifact.id, "stars", addNumbers(nonGithub.stars, sumNumbers(githubRows.map(r => r.stars))));
          setCellIfKnown(artifact.id, "forks", addNumbers(nonGithub.forks, sumNumbers(githubRows.map(r => r.forks))));
          setCellIfKnown(artifact.id, "watchers", addNumbers(nonGithub.watchers, sumNumbers(githubRows.map(r => r.watchers))));
          setCellIfKnown(artifact.id, "open_issues", addNumbers(nonGithub.open_issues, sumNumbers(githubRows.map(r => r.open_issues))));
          setCellIfKnown(artifact.id, "open_prs", addNumbers(nonGithub.open_prs, sumNumbers(githubRows.map(r => r.open_prs))));
        }}
        if (zen.views !== "N/A") setCell(artifact.id, "views", zen.views);
        const nonGithubDownloads = zen.downloads !== "N/A" ? zen.downloads : nonGithub.downloads;
        setCellIfKnown(artifact.id, "downloads", sumKnown([nonGithubDownloads, ghDownloads]));
        scheduleCurrentSort();
      }} catch (_) {{}}
    }});
  }});
}})();
</script>
{END}'''


def append_or_replace(original, table):
    if START in original and END in original:
        return re.sub(re.escape(START) + r".*?" + re.escape(END), lambda _: table, original, flags=re.S)
    statcounter = re.search(r"\n<script type=\"text/javascript\">\s*var sc_project=", original)
    if statcounter:
        return original[: statcounter.start()] + "\n\n" + table + "\n" + original[statcounter.start() :]
    return original.rstrip() + "\n\n" + table + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bib", default=DEFAULT_BIB)
    parser.add_argument("--stats", default="artifact_stats.json")
    parser.add_argument("--repos", default="baltsers_repos.json")
    parser.add_argument("--input", default="software.original.html")
    parser.add_argument("--output", default="software.html")
    parser.add_argument("--generated", default="software_artifacts.generated.json")
    parser.add_argument(
        "--identity-by",
        choices=["url_code", "url_repository", "url_project"],
        default="url_code",
        help="BibTeX field used to identify unique artifacts; url_code is the default.",
    )
    parser.add_argument('--sort-by', choices=['auto','downloads','stars'], default='auto')
    parser.add_argument('--audit', default='artifact_audit.json')
    parser.add_argument('--source-label', default=None)
    args = parser.parse_args()

    source_text = read_bib(args.bib)
    bib = parse_bib(args.bib, include_unlinked=True, text=source_text)
    stats = json.loads(Path(args.stats).read_text(encoding="utf-8"))["rows"]
    repos = load_baltsers(args.repos)
    artifacts = build_artifacts(bib, stats, repos, args.identity_by)
    source_label = args.source_label or str(args.bib)
    provenance = {'source':source_label if source_label.startswith(('https://','http://')) else Path(source_label).name,
                  'sha256':hashlib.sha256(source_text.encode('utf-8')).hexdigest(),
                  'entries':len(bib)}
    if args.identity_by == 'url_code':
        audit = audit_index(bib,artifacts,stats,BADGE_CATEGORIES,paper_info)
    else:
        audit = {'status':'legacy identity mode; full source audit applies to url_code mode'}
    audit['input'] = provenance
    table = render_table(artifacts, args.sort_by, provenance)
    original = Path(args.input).read_text(encoding="utf-8")
    updated = append_or_replace(original, table)
    write_if_changed(args.output,updated)
    write_if_changed(args.generated,json.dumps(artifacts, indent=2))
    write_if_changed(args.audit,json.dumps(audit,indent=2))
    print(json.dumps({'source':provenance,'audit':audit['status'],
                      'badge_counts':audit.get('badge_counts',{})},indent=2))
    print(json.dumps({"artifacts": len(artifacts), "output": args.output}, indent=2))


if __name__ == "__main__":
    main()
