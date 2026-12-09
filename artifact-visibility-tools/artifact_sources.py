"""Shared bibliography input, URL identity, and source aggregation."""
import hashlib
import re
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

DEFAULT_BIB = 'https://chapering.github.io/pubs/hcaipub.bib'
CODE_FIELDS = ['url_code', 'url_backup', 'url_backup2', 'url_project', 'url-alternative', 'url_alternative']
DATA_FIELDS = ['url_dataset', 'url_backup', 'url_backup2', 'url_project', 'url_zenodo',
               'url_figshare', 'url_fighsare', 'url-alternative', 'url_alternative']
URL_FIELDS = list(dict.fromkeys(CODE_FIELDS + DATA_FIELDS + ['url_docker', 'url_repository'] +
                               [f'url_repo{i}' for i in range(2, 11)]))
METRICS = ['views', 'downloads', 'stars', 'forks', 'watchers', 'open_issues', 'open_prs']


def read_bib(source=None):
    source = str(source or DEFAULT_BIB)
    if source.startswith(('https://', 'http://')):
        with urlopen(Request(source, headers={'User-Agent': 'artifact-visibility-tools'}), timeout=30) as response:
            text = response.read().decode('utf-8-sig')
    else:
        with Path(source).open(encoding='utf-8-sig',newline='') as stream:
            text = stream.read()
    if not re.search(r'@\w+\s*[{(]', text):
        raise ValueError(f'Input is not a BibTeX bibliography: {source}')
    return text


def source_id(url):
    url = (url or '').strip().replace('\\&', '&')
    u = urlsplit(url)
    host, path = u.netloc.lower(), u.path.rstrip('/')
    parts = path.strip('/').split('/')
    if host in ('github.com', 'www.github.com', 'bitbucket.org') and len(parts) >= 2:
        return ('github' if 'github' in host else 'bitbucket', '/'.join(parts[:2]).removesuffix('.git').lower())
    match = re.search(r'/(?:records?/|10\.5281/zenodo\.)(\d+)', path)
    if (host in ('zenodo.org', 'www.zenodo.org', 'doi.org', 'dx.doi.org')) and match:
        return 'zenodo', match[1]
    match = re.search(r'm9\.figshare\.(\d+)', path) if host in ('doi.org','dx.doi.org') else None
    if not match and (host == 'figshare.com' or host.endswith('.figshare.com')):
        match = re.search(r'/articles/(?:[^/]+/)*?(\d+)(?:/\d+)?$', path)
    if match:
        return 'figshare', match[1]
    if host == 'figshare.com' or host.endswith('.figshare.com'):
        return 'figshare-share', host+path
    return 'other', host+path+('?' + u.query if u.query else '')


def repo_url(url):
    kind, ident = source_id(url)
    if kind not in ('github','bitbucket'):
        return None
    u = urlsplit(url.strip())
    parts = u.path.strip('/').split('/')
    name = parts[1].removesuffix('.git')
    return {'kind':kind, 'name':name, 'full_name':parts[0]+'/'+name,
            'html_url':f'https://{"github.com" if kind == "github" else "bitbucket.org"}/{parts[0]}/{name}'}


def linked_urls(row):
    seen = set()
    for field in URL_FIELDS:
        url = (row.get(field) or '').strip()
        if not url:
            continue
        ident = source_id(url)
        if ident in seen:
            continue
        seen.add(ident)
        yield field, url


def number(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def sum_metrics(sources):
    result = {}
    for metric in METRICS:
        values = [number(s.get('cached',{}).get(metric)) for s in sources]
        known = [v for v in values if v is not None]
        result[metric] = sum(known) if known else 'N/A'
    return result


def build_code_artifacts(rows, stats, repos, paper_info, badges, platform):
    by_source = {}
    invalid = set()
    for stat in stats:
        ident = source_id(stat.get('project_link') or stat.get('artifact') or '')
        if stat.get('invalid'):
            invalid.add(ident)
        cached = by_source.setdefault(ident,{})
        for metric in METRICS:
            if number(stat.get(metric)) is not None:
                cached[metric] = number(stat[metric])
    # Metadata cache is only a fallback. Never synthesize release downloads,
    # watcher counts or issue-only counts from incompatible GitHub fields.
    for repo in repos:
        cached = by_source.setdefault(source_id(repo['html_url']),{})
        for metric in ('stars','forks'):
            if number(repo.get(metric)) is not None:
                cached.setdefault(metric,number(repo[metric]))
    artifacts = {}
    for row in rows:
        primary = repo_url(row.get('url_code') or '')
        if not primary:
            continue
        ident = source_id(primary['html_url'])
        if ident in invalid:
            continue
        if ident not in artifacts:
            artifacts[ident] = {
                'id':'artifact-'+hashlib.sha256(repr(ident).encode()).hexdigest()[:16],
                'name':primary['name'], 'centralRepo':primary['full_name'],
                'centralUrl':primary['html_url'], 'githubRepos':[], 'alternativeArtifacts':{},
                'papers':[], 'paperKeys':[], 'badges':[], 'badgeEvidence':[], 'sources':[], '_seen':set(),
            }
        art = artifacts[ident]
        for field,url in [('url_code',primary['html_url']), *linked_urls(row)]:
            sid = source_id(url)
            if sid in art['_seen']:
                continue
            art['_seen'].add(sid)
            code = repo_url(url)
            display_url = code['html_url'] if code else url
            if sid != ident:
                art['alternativeArtifacts'][display_url] = platform(display_url)
            if sid[0] == 'github':
                art['githubRepos'].append(code['full_name'])
            art['sources'].append({'kind':sid[0], 'identifier':sid[1], 'url':display_url,
                                   'cached':by_source.get(sid,{}).copy()})
        info = paper_info(row)
        if info not in art['papers']:
            art['papers'].append(info)
        if row['key'] not in art['paperKeys']:
            art['paperKeys'].append(row['key'])
            art['badgeEvidence'].append({'key':row['key'],'note':row.get('note',''),
                                         'badges':badges(row)})
        art['badges'] = list(dict.fromkeys(art['badges']+badges(row)))
    for art in artifacts.values():
        del art['_seen']
        art['cached'] = sum_metrics(art['sources'])
        art['cachedNonGithub'] = sum_metrics([s for s in art['sources'] if s['kind'] != 'github'])
    return list(artifacts.values())
