"""Evidence-first discovery statistics from publication PDFs and linked artifacts."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
import csv
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

from bib_reader import read_entries
from evidence import VERSION, extract_claims, merge_claims, normalize, count_value
from pdf_scan import extract_pdf, file_digest, match_entries

DEFAULT_DIRECTORY=r'D:\GithubRepo\chapering.github.io\pubs'
DEFAULT_OUTPUT=Path(__file__).resolve().parent/'results'
ARTIFACT_FIELD=re.compile(r'^url[_-].*(?:code|repository|repo\d*|project|backup\d*|dataset|zenodo|figshare|fighsare|alternative|alterative|artifact|cve|vuln|finding)',re.I)
ARTIFACT_HOST=re.compile(r'github\.com|bitbucket\.org|zenodo\.org|figshare\.com|sourceforge\.net|4open\.science|doi\.org/10\.(?:5281|6084)',re.I)


def atomic_write(path,raw):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    raw=raw.encode('utf-8') if isinstance(raw,str) else raw
    if path.exists() and path.read_bytes()==raw: return
    fd,tmp=tempfile.mkstemp(dir=path.parent,suffix='.tmp')
    try:
        with os.fdopen(fd,'wb') as stream:stream.write(raw)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)


def save_json(path,value):
    atomic_write(path,json.dumps(value,ensure_ascii=False,indent=2))


def write_csv(path,rows,fields):
    stream=io.StringIO(newline='');writer=csv.DictWriter(stream,fieldnames=fields,extrasaction='ignore')
    writer.writeheader()
    for row in rows:
        writer.writerow({key:json.dumps(value,ensure_ascii=False) if isinstance(value,(list,dict)) else value for key,value in row.items()})
    atomic_write(path,stream.getvalue())


def scan_pdfs(args,entries):
    directory=Path(args.directory).resolve()
    files=sorted(p for p in directory.rglob('*') if p.is_file() and p.suffix.lower()=='.pdf')
    if args.max_pdfs is not None:files=files[:args.max_pdfs]
    cache_dir=args.output/'cache/pdfs';cache_dir.mkdir(parents=True,exist_ok=True)
    documents=[];jobs={};completed=0
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        for path in files:
            digest=file_digest(path)
            matched,method=match_entries(path,entries)
            paper_ids=sorted(entry['key'] for entry in matched) or ['pdf:'+digest[:20]]
            doc={'path':str(path),'sha256':digest,'paper_ids':paper_ids,
                 'paper_match':method,'titles':[e.get('title','') for e in matched],
                 'artifact_fields':[{k:v for k,v in e.items() if ARTIFACT_FIELD.search(k)} for e in matched]}
            cached=cache_dir/(digest+'.json')
            if cached.exists():
                try:
                    extracted=json.loads(cached.read_text(encoding='utf-8'))
                    doc.update(extracted);doc['extraction_status']='cached';documents.append(doc);completed+=1
                    print(f'PDF [{completed}/{len(files)}] cached {path.name}',flush=True)
                    continue
                except (ValueError,OSError):pass
            jobs[pool.submit(extract_pdf,path)]=(doc,cached)
        for job in as_completed(jobs):
            doc,cached=jobs[job];completed+=1
            try:
                extracted=job.result();save_json(cached,extracted);doc.update(extracted);doc['extraction_status']='extracted'
                print(f"PDF [{completed}/{len(files)}] {Path(doc['path']).name}: {doc['page_count']} pages",flush=True)
            except Exception as exc:
                doc.update({'pages':[],'page_count':0,'extraction_status':'failed','error':repr(exc)})
                print(f"PDF [{completed}/{len(files)}] FAILED {doc['path']}: {exc}",flush=True)
            documents.append(doc)
    return sorted(documents,key=lambda doc:doc['path'])


def pdf_claims(documents):
    claims=[]
    for doc in documents:
        in_references=False
        for page in doc['pages']:
            if page['reference_heading']:in_references=True
            locator={'kind':'pdf','path':doc['path'],'page':page['page'],'sha256':doc['sha256'],
                     'section':'references_or_later' if in_references else 'body'}
            found=extract_claims(page['text'],locator,doc['paper_ids'])
            if page.get('errors'):
                for claim in found:claim['flags'].append('PDF extraction warnings: '+'; '.join(page['errors']))
            if in_references:
                for claim in found:claim['flags'].append('This page is in or after a references section; check bibliography/appendix context.')
            claims.extend(found)
    return claims


def artifact_seeds(documents,args):
    seeds=[]
    for doc in documents:
        for fields in doc['artifact_fields']:
            for field,url in fields.items():
                if url.startswith(('http://','https://')):
                    seeds.append({'url':url,'paper_ids':doc['paper_ids'],'origin':doc['path'],
                                  'relation':'bib:'+field,'depth':0})
        for page in doc['pages']:
            for url in page['urls']:
                if not ARTIFACT_HOST.search(url):continue
                nearby=''
                offset=page['text'].find(url)
                if offset>=0:nearby=page['text'][max(0,offset-250):offset+len(url)+100]
                explicit=bool(re.search(r'artifact|source code|our (?:code|data)|available|reproduc|replication|cve',nearby,re.I))
                if explicit or (args.include_reference_links and page['page']<=5):
                    seeds.append({'url':url,'paper_ids':doc['paper_ids'],'origin':doc['path']+':'+str(page['page']),
                                  'relation':'pdf_artifact_context' if explicit else 'pdf_link_unverified', 'depth':0})
    return seeds


def apply_reviews(claims,path):
    if not path or not path.exists():return
    reviews=json.loads(path.read_text(encoding='utf-8'))
    known={claim['id']:claim for claim in claims}
    for ident,review in reviews.items():
        if ident not in known:raise ValueError(f'Review refers to absent claim {ident}; source changed?')
        if review.get('decision') not in ('accept','reject'):raise ValueError('Review decision must be accept or reject')
        claim=known[ident]
        # A review accepts/rejects existing evidence; it cannot silently add numbers.
        claim['review_status']='reviewed_accepted' if review['decision']=='accept' else 'reviewed_rejected'
        if review.get('metrics'):
            for metric in review['metrics']:
                number_text=metric.get('number_text','')
                if not number_text or not re.search(r'(?<![\w,])'+re.escape(number_text)+r'(?![\w,])',claim['quote'],re.I):
                    raise ValueError(f'Reviewed number is not present in the source excerpt: {ident}')
                if count_value(number_text)!=metric.get('value'):
                    raise ValueError(f'Reviewed count differs from its quoted number: {ident}')
                if not metric.get('scope') or not review.get('reviewer'):
                    raise ValueError('Manually classified counts require a scope and reviewer')
            claim.setdefault('automatic_metrics',claim['metrics'])
            claim['metrics']=review['metrics']
        claim['review']=review


def write_pdf_inventory(output,documents):
    inventory=[]
    for doc in documents:
        row={k:v for k,v in doc.items() if k not in ('pages','artifact_fields')}
        pages=doc.get('pages')
        cached=output/'cache/pdfs'/(doc['sha256']+'.json')
        if pages is None and cached.exists():pages=json.loads(cached.read_text(encoding='utf-8'))['pages']
        if pages is not None:
            row['pages_requiring_ocr_or_visual_review']=[{'page':p['page'],'errors':p.get('errors',[]),
                'low_text':p['requires_ocr_or_visual_review']} for p in pages
                if p['requires_ocr_or_visual_review'] or p.get('errors')]
        inventory.append(row)
    save_json(output/'pdf_inventory.json',inventory)
    return sum(len(row.get('pages_requiring_ocr_or_visual_review',[])) for row in inventory)


def reports(args,documents,claims,artifact_docs,coverage,seeds):
    claims=merge_claims(claims)
    apply_reviews(claims,args.reviews)
    totals=Counter(claim['review_status'] for claim in claims)
    cves=sorted({cve for claim in claims for cve in claim['cve_mentions']})
    visual_review_pages=write_pdf_inventory(args.output,documents)
    paper_index=defaultdict(lambda:{'pdfs':[],'titles':[],'claim_ids':[],'metric_claims':defaultdict(list),'artifacts':[]})
    for doc in documents:
        for key in doc['paper_ids']:
            row=paper_index[key];row['pdfs'].append(doc['path']);row['titles'].extend(doc['titles'])
    for claim in claims:
        for key in claim['paper_ids']:
            row=paper_index[key];row['claim_ids'].append(claim['id'])
            if claim['review_status']!='reviewed_rejected':
                for metric in claim['metrics']:
                    row['metric_claims'][metric['metric']].append({'value':metric['value'],'claim_id':claim['id'],
                                                                  'review_status':claim['review_status']})
    for doc in artifact_docs:
        for key in doc['paper_ids']:paper_index[key]['artifacts'].append(doc['url'])
    for row in paper_index.values():
        for key in ('pdfs','titles','claim_ids','artifacts'):row[key]=list(dict.fromkeys(row[key]))
        row['metrics_requiring_scope_review']=[key for key,values in row['metric_claims'].items() if len({x['value'] for x in values})>1]
    summary={'pdf_files':len(documents),'pdf_pages':sum(doc['page_count'] for doc in documents),
             'pdf_extraction_failures':sum(doc['extraction_status']=='failed' for doc in documents),
             'pages_requiring_ocr_or_visual_review':visual_review_pages,
             'artifact_documents_read':len(artifact_docs),'artifact_coverage_records':len(coverage),
             'artifact_statuses':dict(Counter(row['status'] for row in coverage)),
             'claim_records':len(claims),'review_status_counts':dict(totals),'distinct_cve_identifiers_mentioned':len(cves),
             'interpretation':'CVE mentions and unreviewed count candidates are NOT confirmed discoveries. No overall discovery total is inferred.',
             'limits':{key:getattr(args,key) for key in ('max_depth','max_artifact_documents','max_docs_per_artifact','max_artifact_links','max_download_mb','max_total_download_mb')}}
    data={'schema_version':VERSION,'summary':summary,'papers':paper_index,
          'claims':claims,'cve_identifiers_mentioned':cves}
    save_json(args.output/'artifact_coverage.json',coverage)
    save_json(args.output/'artifact_seeds.json',seeds)
    save_json(args.output/'artifact_documents.json',[{k:v for k,v in doc.items() if k!='text'} for doc in artifact_docs])
    render_outputs(args.output,data)
    return summary


def render_outputs(output,data):
    claims=data['claims'];summary=data['summary'];paper_index=data['papers']
    from discovery_summary import build_summary, summary_html, public_report_html, jekyll_report_html, source_link as evidence_source_link, METRICS
    print('Summarizing discovery outcomes from cached PDFs and artifact evidence...',flush=True)
    statistics=build_summary(output,data)
    save_json(output/'summary_statistics.json',statistics)
    summary_rows=[]
    for paper in statistics['papers']:
        summary_rows.append({'paper_id':paper['paper_id'],'titles':paper['titles'],
            **{key:paper['metrics'].get(key,{}).get('value') for key in METRICS},
            'cve_ids':paper['cve_ids'],'bad_patched_cve_ids':paper['bad_patched_cve_ids'],
            'measurements':paper.get('measurements',[]),
            'metric_states':{key:cell['state'] for key,cell in paper['metrics'].items()},
            'metric_bounds':{key:cell['bound'] for key,cell in paper['metrics'].items()},
            'conflicting_values':{key:cell['reported_values'] for key,cell in paper['metrics'].items() if cell['state']=='conflicting'},
            'evidence_ids':{key:cell['evidence_ids'] for key,cell in paper['metrics'].items()}})
    summary_rows.append({'paper_id':'REPORTED_COUNT_SUM_NOT_DEDUPLICATED',
        **{key:statistics['totals'][key]['reported_count_sum'] for key in METRICS},'cve_ids':statistics['cve_ids'],
        'metric_bounds':{key:statistics['totals'][key]['bound'] for key in METRICS},
        'bad_patched_cve_ids':statistics['bad_patched_cve_ids']})
    write_csv(output/'summary_statistics.csv',summary_rows,['paper_id','titles',*METRICS,'cve_ids','bad_patched_cve_ids','measurements','metric_states','metric_bounds','conflicting_values','evidence_ids'])
    write_csv(output/'measured_findings.csv',[item for paper in statistics['papers'] for item in paper.get('measurements',[])],
              ['paper_id','key','label','value','unit','scope','parent','components','evidence_ids'])
    write_csv(output/'summary_evidence.csv',statistics['evidence'].values(),['id','paper_id','quote','locator','source_url'])
    data['discovery_statistics']={'summary_file':'summary_statistics.json','totals':statistics['totals'],
                                  'distinct_discovery_linked_cve_ids':statistics['cve_ids']}
    statistics_html=summary_html(statistics,public=False)
    atomic_write(output/'report.html',public_report_html(statistics))
    atomic_write(output/'report.jekyll.html',jekyll_report_html(statistics))
    save_json(output/'findings.json',data)
    write_csv(output/'claims.csv',claims,['id','paper_ids','review_status','metrics','measured_candidates','cve_mentions','locator','quote','flags','other_locations'])
    write_csv(output/'paper_summary.csv',[{'paper_id':key,**row} for key,row in paper_index.items()],
              ['paper_id','titles','pdfs','metric_claims','metrics_requiring_scope_review','artifacts','claim_ids'])
    accepted=[claim for claim in claims if claim['review_status']=='reviewed_accepted']
    write_csv(output/'reviewed_claims.csv',accepted,
              ['id','paper_ids','review_status','metrics','locator','quote','review'])
    reviewed_metrics=[{**metric,'claim_id':claim['id'],'paper_ids':claim['paper_ids'],
                       'locator':claim['locator'],'quote':claim['quote'],'reviewer':claim['review'].get('reviewer','')}
                      for claim in accepted for metric in claim['metrics']]
    write_csv(output/'reviewed_metrics.csv',reviewed_metrics,
              ['paper_ids','metric','value','scope','basis','number_text','claim_id','locator','quote','reviewer'])
    rows=[]
    for claim in sorted(claims,key=lambda c:c['review_status']!='reviewed_accepted'):
        quote=html.escape(claim['quote'])
        locator=claim['locator'];location=html.escape(json.dumps(locator,ensure_ascii=False))
        locations=html.escape(json.dumps(claim.get('other_locations',[]),ensure_ascii=False))
        metrics=''.join('<div class="metric"><b>'+html.escape(str(m['value']))+'</b> '+html.escape(m['metric'].replace('_',' '))+
                        ('<small>'+html.escape(m['scope'])+'</small>' if m.get('scope') else '')+'</div>' for m in claim['metrics'])
        if not metrics:metrics='<small>'+('Measured security/privacy outcomes' if claim.get('measured_candidates') else 'CVE mention / contextual evidence')+'</small>'
        source=evidence_source_link(locator)
        label=Path(locator['path']).name if locator.get('path') else 'Artifact source'
        if locator.get('page'):label+=' | PDF page '+str(locator['page'])
        source_link=f'<a href="{html.escape(source,quote=True)}" rel="noopener noreferrer">{html.escape(label)}</a>' if source else ''
        titles='<br>'.join(html.escape(title) for key in claim['paper_ids'] for title in paper_index.get(key,{}).get('titles',[]))
        flags='<br>'.join(html.escape(flag) for flag in claim['flags'])
        rows.append(f'<tr data-status="{claim["review_status"]}"><td>{titles}<small>{html.escape(", ".join(claim["paper_ids"]))}<br>{claim["id"]}</small></td><td><strong class="status">{claim["review_status"].replace("_"," ")}</strong>{metrics}</td><td>{quote}<p>{source_link}</p><details><summary>Provenance and review warnings</summary>{location}<p>{flags}</p><p>Other locations: {locations}</p></details></td></tr>')
    body='\n'.join(rows)
    atomic_write(output/'audit_report.html',f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Discovery evidence ledger</title>
<style>body{{font:14px system-ui;margin:24px;color:#20252a;line-height:1.5}}h1{{font-size:26px}}table{{border-collapse:collapse;width:100%;table-layout:fixed}}td,th{{border-bottom:1px solid #ddd;padding:12px;vertical-align:top;overflow-wrap:anywhere;text-align:left}}th{{background:#edf3f1;position:sticky;top:0}}th:first-child{{width:21%}}th:nth-child(2){{width:25%}}small{{display:block;color:#526168;font-size:12px;margin-top:5px}}details{{margin-top:8px;color:#526168}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}.metric{{margin-top:10px}}.status{{font-size:12px;text-transform:uppercase;color:#57676f}}[data-status="reviewed_accepted"] .status{{color:#17633f}}a{{color:#126b83}}input,select{{font:inherit;padding:6px;border:1px solid #aab9bc;border-radius:4px;max-width:100%;box-sizing:border-box}}label{{display:inline-block;margin:8px 16px 8px 0}}.counts{{border-top:1px solid #cbd7d2;border-bottom:1px solid #cbd7d2;padding:14px 0}}@media(max-width:600px){{body{{margin:12px}}td,th{{padding:7px;font-size:12px}}h1{{font-size:22px}}}}</style>
<style>@media(max-width:600px){{thead{{display:none}}tbody tr{{display:block;border-bottom:1px solid #cbd7d2;padding:14px 0}}td{{display:block;border:0;padding:6px 0;font-size:14px}}td:first-child{{font-weight:600}}td small{{font-weight:400}}}}</style>
<style>.summary-scroll{{max-width:100%;overflow-x:auto;margin-bottom:28px;border-top:1px solid #cbd7d2}}.summary-scroll table{{min-width:2400px;table-layout:fixed}}.summary-scroll th:first-child{{width:270px}}.summary-scroll th:nth-child(2){{width:140px}}.summary-scroll th,.summary-scroll td{{font-size:13px}}.summary-scroll th{{position:static}}.summary-scroll details{{font-size:12px}}.summary-scroll tfoot{{background:#edf3f1}}.summary-overview{{margin:16px 0 20px;table-layout:fixed}}.summary-overview th:first-child{{width:29%}}.summary-overview th:nth-child(2){{width:auto}}.missing{{color:#66757b}}h2{{font-size:20px;margin-top:28px}}@media(max-width:600px){{.summary-scroll thead,.summary-overview thead{{display:table-header-group}}.summary-scroll tbody tr,.summary-overview tbody tr{{display:table-row;padding:0}}.summary-scroll td,.summary-scroll th,.summary-overview td,.summary-overview th{{display:table-cell;font-size:12px;padding:8px;vertical-align:top}}.summary-overview small{{font-size:11px}}}}</style>
<style>.summary-overview th{{position:static}}[hidden]{{display:none!important}}</style>
<h1>Real-World Discoveries</h1>
{statistics_html}
<h2 id="evidence-ledger">Discovery Evidence Ledger</h2>
<p class="counts"><b>{summary['pdf_files']}</b> PDFs / <b>{summary['pdf_pages']}</b> pages &nbsp; | &nbsp; <b>{summary['artifact_documents_read']}</b> artifact documents/pages &nbsp; | &nbsp; <b>{summary['review_status_counts'].get('reviewed_accepted',0)}</b> accepted source statements / <b>{summary['review_status_counts'].get('needs_review',0)}</b> awaiting review</p>
<p>Source-reported evidence, not independently verified discoveries. CVE mentions, benchmark populations and repeated findings are not lab totals.</p>
<p><a href="reviewed_metrics.csv">Reviewed metrics</a> &middot; <a href="claims.csv">All evidence</a> &middot; <a href="artifact_coverage.json">Artifact coverage and failures</a></p>
<details><summary>Run coverage and limits</summary><pre>{html.escape(json.dumps(summary,indent=2))}</pre></details>
<p><label>Search <input id="search" type="search"></label> <label>Status <select id="status"><option value="">All</option><option>needs_review</option><option>reviewed_accepted</option><option>reviewed_rejected</option></select></label> <output id="matches"></output></p>
<table id="claim-ledger"><thead><tr><th>Paper / Claim</th><th>Candidate metrics / Review</th><th>Source evidence</th></tr></thead><tbody>{body}</tbody></table>
<script>const rows=[...document.querySelectorAll('#claim-ledger tbody tr')];function filter(){{const q=document.querySelector('#search').value.toLowerCase(),s=document.querySelector('#status').value;let n=0;for(const row of rows){{row.hidden=Boolean((s&&row.dataset.status!==s)||(q&&!row.textContent.toLowerCase().includes(q)));if(!row.hidden)n++;}}document.querySelector('#matches').textContent=n+' matching statements';}}document.querySelector('#search').addEventListener('input',filter);document.querySelector('#status').addEventListener('change',filter);filter();</script></html>''')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',nargs='?',default=DEFAULT_DIRECTORY)
    parser.add_argument('--bib',type=Path)
    parser.add_argument('--output',type=Path,default=DEFAULT_OUTPUT)
    parser.add_argument('--workers',type=int,default=2)
    parser.add_argument('--offline',action='store_true')
    parser.add_argument('--cached-only',action='store_true',help='Read PDFs and cached artifact bodies; never access the network')
    parser.add_argument('--include-reference-links',action='store_true')
    parser.add_argument('--max-pdfs',type=int)
    parser.add_argument('--max-depth',type=int,default=3)
    parser.add_argument('--max-artifact-documents',type=int,default=3000)
    parser.add_argument('--max-docs-per-artifact',type=int,default=100)
    parser.add_argument('--max-artifact-links',type=int,default=2000)
    parser.add_argument('--max-download-mb',type=float,default=32)
    parser.add_argument('--max-total-download-mb',type=float,default=512)
    parser.add_argument('--artifact-cache-hours',type=float,default=24)
    parser.add_argument('--reviews',type=Path)
    args=parser.parse_args()
    if not Path(args.directory).is_dir():parser.error(f'PDF directory does not exist: {args.directory}')
    if args.workers<1 or args.max_depth<0:parser.error('workers must be positive; depth cannot be negative')
    if args.max_pdfs is not None and args.max_pdfs<0:parser.error('max-pdfs cannot be negative')
    for key in ('max_artifact_documents','max_docs_per_artifact','max_artifact_links','max_download_mb','max_total_download_mb','artifact_cache_hours'):
        if getattr(args,key)<=0:parser.error(key.replace('_','-')+' must be positive')
    args.output=args.output.resolve();args.output.mkdir(parents=True,exist_ok=True)
    bib=args.bib or Path(args.directory)/'hcaipub.bib'
    entries=read_entries(bib.read_text(encoding='utf-8-sig')) if bib.exists() else []
    started=time.time()
    documents=scan_pdfs(args,entries)
    seeds=artifact_seeds(documents,args)
    claims=pdf_claims(documents)
    artifact_docs=[];coverage=[]
    if not args.offline:
        from artifacts import ArtifactCrawler
        crawler=ArtifactCrawler(args)
        artifact_docs,coverage=crawler.crawl(seeds)
        for doc in artifact_docs:
            claims.extend(extract_claims(doc['text'],doc['locator'],doc['paper_ids']))
    else:
        coverage=[{'url':seed['url'],'status':'not_fetched_offline','paper_ids':seed['paper_ids']} for seed in seeds]
    summary=reports(args,documents,claims,artifact_docs,coverage,seeds)
    save_json(args.output/'run.json',{'directory':str(Path(args.directory).resolve()),'bib':str(bib),
              'started_at':started,'finished_at':time.time(),'offline':args.offline,'cached_only':args.cached_only,'summary':summary})
    print(json.dumps(summary,indent=2),flush=True)


if __name__=='__main__':
    main()
