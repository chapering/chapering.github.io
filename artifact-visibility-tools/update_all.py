"""Collect artifact counters and update the software page using Python only."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen

from artifact_sources import DEFAULT_BIB
from incremental import VERSION, file_hash, fingerprint, write_if_changed, json_text


def fetch_repositories(owner, destination):
    headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'artifact-visibility-tools'}
    if os.environ.get('GITHUB_TOKEN'):
        headers['Authorization'] = 'Bearer ' + os.environ['GITHUB_TOKEN']
    repos = []
    page = 1
    try:
        while True:
            request = Request(f'https://api.github.com/users/{owner}/repos?per_page=100&page={page}', headers=headers)
            with urlopen(request, timeout=30) as response:
                batch = json.loads(response.read().decode('utf-8'))
            repos.extend(batch)
            if len(batch) < 100:
                break
            page += 1
    except Exception:
        if destination.is_file():
            print('Repository refresh unavailable; using the existing repository cache.', flush=True)
            return
        raise
    fd, temporary = tempfile.mkstemp(dir=destination.parent, suffix='.json.tmp')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(repos, stream, indent=2)
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=Path(__file__).resolve().parent.parent,
                        help='Website root; defaults to the parent of artifact-visibility-tools')
    parser.add_argument('--bib', default=DEFAULT_BIB, help='Local BibTeX path or HTTP(S) URL')
    parser.add_argument('--software', default='_pages/software.html', help='Existing software page to update')
    parser.add_argument('--stats', default='artifact_stats.json')
    parser.add_argument('--repos', default='baltsers_repos.json')
    parser.add_argument('--generated', default='software_artifacts.generated.json')
    parser.add_argument('--source-cache', default='artifact_source.bib')
    parser.add_argument('--http-cache', default='artifact_http_cache.json')
    parser.add_argument('--state', default='artifact_update_state.json')
    parser.add_argument('--audit', default='artifact_audit.json')
    parser.add_argument('--owner', default='baltsers')
    parser.add_argument('--identity-by', choices=['url_code', 'url_repository', 'url_project'], default='url_code')
    parser.add_argument('--github-mode', choices=['public-api', 'skip'], default='public-api')
    parser.add_argument('--sort-by', choices=['auto', 'downloads', 'stars'], default='auto')
    parser.add_argument('--cache-hours', type=float, default=6)
    parser.add_argument('--refresh-hours', type=float, default=24,
                        help='Recheck counters for unchanged sources after this many hours')
    parser.add_argument('--changed-only', action='store_true', help='Do not refresh successful unchanged sources just because they are old')
    parser.add_argument('--force-refresh', action='store_true', help='Check all linked sources and bypass the HTTP response cache')
    return parser


def run(args):
    root = args.project_root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f'Website root does not exist: {root}')

    def project_path(value):
        path = Path(value).expanduser()
        return (path if path.is_absolute() else root / path).resolve()

    software = project_path(args.software)
    if not software.is_file():
        raise ValueError(f'Software page does not exist: {software}. Use --software to select it.')
    if args.cache_hours < 0 or args.refresh_hours < 0:
        raise ValueError('--cache-hours and --refresh-hours must be zero or positive')
    bib = args.bib
    source_path = None
    if not bib.startswith(('https://', 'http://')):
        source_path = project_path(bib)
        if not source_path.is_file():
            raise ValueError(f'BibTeX input does not exist: {source_path}')
        bib = str(source_path)

    outputs = {name:project_path(getattr(args, name)) for name in
               ('stats', 'repos', 'generated', 'source_cache', 'http_cache', 'state', 'audit')}
    protected = {software}
    if source_path:
        protected.add(source_path)
    if len(set(outputs.values())) != len(outputs) or protected.intersection(outputs.values()):
        raise ValueError('Cache/data paths must be distinct and cannot overwrite the page or source BibTeX')
    if source_path == software:
        raise ValueError('Source bibliography and software page must be different files')
    for path in outputs.values():
        path.parent.mkdir(parents=True, exist_ok=True)

    tools_dir = Path(__file__).resolve().parent
    state = {}
    if outputs['state'].is_file():
        try:
            state = json.loads(outputs['state'].read_text(encoding='utf-8'))
        except ValueError:
            print('Ignoring an unreadable incremental manifest; rebuilding after collection.',flush=True)
    repo_checked_at = state.get('repo_checked_at',0)
    repo_due = not args.changed_only and time.time()-repo_checked_at >= args.refresh_hours*3600
    if args.identity_by != 'url_code' and (args.force_refresh or not outputs['repos'].is_file() or repo_due):
        print(f'Fetching central GitHub repositories for {args.owner}...', flush=True)
        fetch_repositories(args.owner, outputs['repos'])
        repo_checked_at = time.time()
    print(f'Collecting publication artifact stats from {bib}...', flush=True)
    collect_command = [
        sys.executable, str(tools_dir / 'collect_artifact_stats.py'), bib, str(outputs['stats']),
        '--identity-by', args.identity_by, '--owner', args.owner,
        '--repo-cache', str(outputs['repos']), '--github-mode', args.github_mode,
        '--source-cache', str(outputs['source_cache']), '--http-cache', str(outputs['http_cache']),
        '--cache-hours', str(args.cache_hours), '--refresh-hours', str(args.refresh_hours),
    ]
    if args.changed_only:
        collect_command.append('--changed-only')
    if args.force_refresh:
        collect_command.append('--force-refresh')
    subprocess.run(collect_command, cwd=root, check=True)
    if bib == DEFAULT_BIB and (root/'pubs/hcaipub.bib').is_file():
        from artifact_audit import bibliography_differences
        from build_software_table import parse_bib, BADGE_CATEGORIES
        differences=bibliography_differences(
            parse_bib(outputs['source_cache'],include_unlinked=True),
            parse_bib(root/'pubs/hcaipub.bib',include_unlinked=True),BADGE_CATEGORIES)
        if differences['missing_badges'] or differences['local_only_keys']:
            print('WARNING: the selected ONLINE bibliography differs from local pubs/hcaipub.bib.',flush=True)
            print(f"  Local-only papers: {len(differences['local_only_keys'])}; local papers with additional badge notes: {len(differences['missing_badges'])}.",flush=True)
            for row in differences['missing_badges']:
                print(f"  {row['key']}: missing from online notes: {', '.join(row['missing_badges'])}",flush=True)
            print('  Use --bib pubs/hcaipub.bib to build from the curated local file. No metadata was silently merged.',flush=True)
    signature = fingerprint({
        'version':VERSION, 'bib':file_hash(outputs['source_cache']),
        'stats':file_hash(outputs['stats']), 'repos':file_hash(outputs['repos']),
        'sort':args.sort_by, 'identity':args.identity_by,
        'builder':file_hash(tools_dir/'build_software_table.py'),
        'sources':file_hash(tools_dir/'artifact_sources.py'),
        'audit_code':file_hash(tools_dir/'artifact_audit.py'),
    })
    if (state.get('signature') == signature and state.get('software_hash') == file_hash(software)
            and outputs['generated'].is_file() and state.get('generated_hash') == file_hash(outputs['generated'])
            and outputs['audit'].is_file() and state.get('audit_hash') == file_hash(outputs['audit'])):
        print('No table changes; keeping the existing software page and generated data.',flush=True)
        return
    print(f'Updating the artifact table in {software}...', flush=True)
    subprocess.run([
        sys.executable, str(tools_dir / 'build_software_table.py'),
        '--bib', str(outputs['source_cache']), '--stats', str(outputs['stats']),
        '--repos', str(outputs['repos']), '--input', str(software), '--output', str(software),
        '--generated', str(outputs['generated']), '--identity-by', args.identity_by,
        '--sort-by', args.sort_by,
        '--audit',str(outputs['audit']),'--source-label',bib,
    ], cwd=root, check=True)
    if not outputs['generated'].is_file() or not outputs['audit'].is_file():
        raise ValueError('Table generation did not produce the expected artifact data/audit; success manifest not advanced')
    write_if_changed(outputs['state'],json_text({
        'version':VERSION, 'signature':signature, 'completed_at':time.time(),
        'repo_checked_at':repo_checked_at, 'software_hash':file_hash(software),
        'generated_hash':file_hash(outputs['generated']),
        'audit_hash':file_hash(outputs['audit']),
    }))
    print(f'Updated {software}', flush=True)


def main(argv=None):
    args = argument_parser().parse_args(argv)
    try:
        run(args)
    except subprocess.CalledProcessError as exc:
        print(f'Artifact update stopped: {Path(exc.cmd[1]).name} failed (exit {exc.returncode}).', file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f'Artifact update stopped: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
