"""Validate every generated artifact against the selected bibliography."""
import re
from collections import Counter
from artifact_sources import linked_urls, repo_url, source_id, METRICS, number


def note_badges(note, categories):
    return [name for name in categories if re.search(r'\b'+name+r'\b',note or '',re.I)]


def audit_index(rows, artifacts, stats, categories, paper_info):
    invalid={source_id(r.get('project_link') or r.get('artifact') or '')
             for r in stats if r.get('invalid')}
    groups={}
    skipped=[]
    for row in rows:
        primary=repo_url(row.get('url_code') or '')
        if not primary:
            skipped.append({'key':row['key'],'reason':'No supported repository in url_code',
                            'badges':note_badges(row.get('note'),categories)})
            continue
        ident=source_id(primary['html_url'])
        if ident in invalid:
            skipped.append({'key':row['key'],'reason':'Repository previously returned 404',
                            'badges':note_badges(row.get('note'),categories)})
            continue
        groups.setdefault(ident,[]).append(row)
    actual={source_id(a['centralUrl']):a for a in artifacts}
    if len(actual)!=len(artifacts) or actual.keys()!=groups.keys():
        raise ValueError('Artifact audit failed: missing, extra or duplicate repository rows')
    results=[]
    for ident, papers in groups.items():
        artifact=actual[ident]
        first=repo_url(papers[0]['url_code'])
        expected_badges=set()
        expected_urls={ident}
        expected_papers=set()
        evidence=[]
        for row in papers:
            badges=note_badges(row.get('note'),categories)
            expected_badges.update(badges)
            expected_urls.update(source_id(url) for _,url in linked_urls(row))
            expected_papers.add(paper_info(row))
            evidence.append({'key':row['key'],'note':row.get('note',''),'badges':badges})
        if artifact['name']!=first['name'] or artifact['centralUrl']!=first['html_url']:
            raise ValueError(f'Artifact audit failed: repository name/link mismatch for {ident}')
        if set(artifact['badges'])!=expected_badges:
            raise ValueError(f'Artifact audit failed: badge mismatch for {ident}')
        if set(artifact['papers'])!=expected_papers:
            raise ValueError(f'Artifact audit failed: associated-paper mismatch for {ident}')
        if set(artifact.get('paperKeys',[]))!={p['key'] for p in papers}:
            raise ValueError(f'Artifact audit failed: citation-key mismatch for {ident}')
        if artifact.get('badgeEvidence')!=evidence:
            raise ValueError(f'Artifact audit failed: badge-evidence mismatch for {ident}')
        alts={source_id(url) for url in artifact['alternativeArtifacts']}
        if alts != expected_urls-{ident} or len(alts)!=len(artifact['alternativeArtifacts']):
            raise ValueError(f'Artifact audit failed: missing/duplicate alternative links for {ident}')
        sources=artifact['sources']
        source_keys=[source_id(s['url']) for s in sources]
        if len(source_keys)!=len(set(source_keys)) or set(source_keys)!=expected_urls:
            raise ValueError(f'Artifact audit failed: source deduplication mismatch for {ident}')
        for metric in METRICS:
            values=[number(s.get('cached',{}).get(metric)) for s in sources]
            known=[v for v in values if v is not None]
            expected=sum(known) if known else 'N/A'
            if artifact['cached'].get(metric)!=expected:
                raise ValueError(f'Artifact audit failed: {metric} aggregation mismatch for {ident}')
        results.append({'artifact':artifact['name'],'url':artifact['centralUrl'],
                        'badges':artifact['badges'],'papers':evidence,
                        'sources':len(sources),'counters':artifact['cached']})
    counts=Counter(b for art in artifacts for b in set(art['badges']))
    return {'status':'passed','artifact_count':len(artifacts),'associated_paper_count':sum(map(len,groups.values())),
            'badge_counts':{b:counts[b] for b in categories},'skipped_papers':skipped,
            'artifacts_without_recorded_badges':sum(not art['badges'] for art in artifacts),
            'artifacts':results,
            'scope':'Verifies source notes, badge grouping, names, links, papers, source deduplication and counter arithmetic; does not certify live API freshness.'}


def bibliography_differences(selected, local, categories):
    chosen={row['key']:row for row in selected}
    local_rows={row['key']:row for row in local}
    missing=[]
    for key in chosen.keys() & local_rows.keys():
        extra=set(note_badges(local_rows[key].get('note'),categories))-set(note_badges(chosen[key].get('note'),categories))
        if extra:
            missing.append({'key':key,'title':local_rows[key].get('title',''),
                            'missing_badges':[b for b in categories if b in extra]})
    return {'local_only_keys':sorted(local_rows.keys()-chosen.keys()),
            'selected_only_keys':sorted(chosen.keys()-local_rows.keys()),
            'missing_badges':sorted(missing,key=lambda row:row['key'])}
