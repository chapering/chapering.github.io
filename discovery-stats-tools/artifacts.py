"""Read public artifact documents without executing code or unpacking onto disk."""
from collections import Counter, defaultdict, deque
import csv
import hashlib
from html.parser import HTMLParser
import io
import ipaddress
import json
from pathlib import Path, PurePosixPath
import re
import time
from urllib.parse import urljoin, urlsplit, urlunsplit, unquote, quote
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import zipfile

from evidence import CVE

READABLE={'.md','.markdown','.rst','.txt','.csv','.tsv','.json','.html','.htm','.pdf'}
RELEVANT=re.compile(r'readme|finding|cve|vulnerab|disclos|privacy|confirm|fixed|patch|issue|result|report|bug|security',re.I)
IGNORE=re.compile(r'(^|/)(?:node_modules|\.git|vendor|third_party|site-packages|\.venv|venv|dist-packages)(/|$)',re.I)
PLATFORM=re.compile(r'github\.com|bitbucket\.org|zenodo\.org|figshare\.com|sourceforge\.net|4open\.science|doi\.org/10\.(?:5281|6084)',re.I)


class PageText(HTMLParser):
    def __init__(self):
        super().__init__();self.text=[];self.links=[];self.hidden=0
    def handle_starttag(self,tag,attrs):
        if tag in ('script','style','noscript','nav','header','footer','head'):self.hidden+=1
        if tag=='a' and not self.hidden:
            attrs=dict(attrs)
            if attrs.get('href'):self.links.append(attrs['href'])
        if tag in ('p','div','tr','li','h1','h2','h3','br'):self.text.append('\n')
    def handle_endtag(self,tag):
        if tag in ('script','style','noscript','nav','header','footer','head'):self.hidden=max(0,self.hidden-1)
    def handle_data(self,data):
        if not self.hidden:self.text.append(data)


def canonical(url):
    url=url.strip().replace('\\&','&').rstrip('.,;')
    u=urlsplit(url)
    if u.scheme not in ('http','https') or not u.hostname:raise ValueError('Only public HTTP(S) artifact links are supported')
    if u.username or u.password:raise ValueError('Credential-bearing artifact URLs are not fetched')
    host=u.hostname.lower()
    if re.search(r'[\s\x00-\x1f]',url) or 'http://' in u.path or 'https://' in u.path:
        raise ValueError('Malformed or concatenated URL skipped')
    if host=='localhost' or host.endswith(('.local','.internal')):raise ValueError('Local network URL skipped')
    try:
        if not ipaddress.ip_address(host).is_global:raise ValueError('Non-public IP URL skipped')
    except ValueError as exc:
        if 'Non-public' in str(exc):raise
    path=u.path.rstrip('/')
    # Repository roots and tree links share one archive; file and issue links do not.
    parts=path.strip('/').split('/')
    if host in ('github.com','www.github.com','bitbucket.org') and len(parts)<2:
        raise ValueError('Platform/profile link is not an artifact repository')
    if host in ('github.com','www.github.com','bitbucket.org') and len(parts)>=2 and (len(parts)==2 or (parts[2]=='tree' and len(parts)<=4)):
        path='/'+parts[0]+'/'+parts[1].removesuffix('.git')
        return urlunsplit(('https',host,path,'',''))
    if host in ('doi.org','dx.doi.org'):
        match=re.search(r'10\.5281/zenodo\.(\d+)',path)
        if match:return 'https://zenodo.org/records/'+match[1]
        match=re.search(r'10\.6084/m9\.figshare\.(\d+)',path)
        if match:return 'https://figshare.com/articles/dataset/_/'+match[1]
    if host=='zenodo.org':
        match=re.fullmatch(r'/records?/(\d+)',path)
        if match:return 'https://zenodo.org/records/'+match[1]
    return urlunsplit((u.scheme,host+(':'+str(u.port) if u.port else ''),path,u.query,''))


def provider(url):
    host=urlsplit(url).hostname or ''
    if host in ('github.com','raw.githubusercontent.com','codeload.github.com','api.github.com'):return 'github'
    if host in ('bitbucket.org','api.bitbucket.org'):return 'bitbucket'
    return host


def table_inventory(raw,name,locator):
    suffix=PurePosixPath(name.lower()).suffix
    text=raw.decode('utf-8-sig',errors='replace')
    rows=None
    if suffix in ('.csv','.tsv'):
        delimiter='\t' if suffix=='.tsv' else ','
        rows=list(csv.DictReader(io.StringIO(text),delimiter=delimiter))
    elif suffix=='.json':
        value=json.loads(text)
        if isinstance(value,list) and all(isinstance(item,dict) for item in value):rows=value
        elif isinstance(value,dict):
            for key in ('records','data','vulnerabilities','findings','issues'):
                if isinstance(value.get(key),list) and all(isinstance(item,dict) for item in value[key]):rows=value[key];break
    if rows is None:return None
    ids=set();statuses=Counter();entities=defaultdict(set)
    for row in rows:
        for key,value in row.items():
            if key and 'cve' in key.lower():
                ids.update(f'CVE-{m[1]}-{m[2]}' for m in CVE.finditer(str(value)))
            if key and key.lower() in ('status','state','confirmation','resolution','disclosure_status'):
                statuses[str(value)]+=1
            if key and re.fullmatch(r'project(?:_name)?|repository|repo|package(?:_name)?|app(?:lication)?(?:_name|_id)?|developer(?:_name)?|vendor',key,re.I):
                if value is not None and str(value).strip():entities[key].add(str(value).strip())
    return {'locator':locator,'row_count':len(rows),'column_names':sorted({str(k) for row in rows for k in row}),
            'distinct_cve_column_values':sorted(ids),'raw_status_counts':dict(statuses),
            'entity_column_values':{key:sorted(values) for key,values in entities.items()},
            'distinct_entity_column_value_counts':{key:len(values) for key,values in entities.items()},
            'interpretation':'Counts of artifact table records only; not automatically counts of new discoveries or confirmed vulnerabilities.'}


class ArtifactCrawler:
    def __init__(self,args):
        self.args=args;self.root=args.output/'cache/artifacts';self.root.mkdir(parents=True,exist_ok=True)
        self.index_path=self.root/'http.json'
        self.index=json.loads(self.index_path.read_text(encoding='utf-8')) if self.index_path.exists() else {}
        self.bytes=0;self.blocked=set();self.documents=[];self.coverage=[];self.tables=[]
        self.queue=deque();self.pending={};self.visited={};self.children=defaultdict(set);self.docs_by_root=defaultdict(list)

    def save(self):
        from scan_discoveries import save_json
        save_json(self.index_path,self.index)

    def fetch(self,url):
        url=canonical(url);key=hashlib.sha256(url.encode()).hexdigest()
        old=self.index.get(url);now=time.time()
        if getattr(self.args,'cached_only',False):
            if old and old.get('file') and (self.root/old['file']).exists():
                return (self.root/old['file']).read_bytes(),old['final_url'],old.get('content_type',''),'cached_only'
            raise ValueError('No cached body; network disabled by --cached-only. '+str((old or {}).get('error','')))
        if old and now-old['time']<self.args.artifact_cache_hours*3600:
            if old.get('file') and (self.root/old['file']).exists():
                return (self.root/old['file']).read_bytes(),old['final_url'],old.get('content_type',''),'cached'
            size_failure=old.get('per_file_size_limit_hit')
            if size_failure and self.args.max_download_mb<=old.get('download_limit_mb',0):
                raise ValueError('Cached per-file size limit; increase --max-download-mb to retry')
            if not re.search(r'budget|size limit|Download size',old.get('error',''),re.I):
                raise ValueError('Cached '+old.get('status','fetch failure')+': '+old.get('error',''))
        if provider(url) in self.blocked:raise ValueError('Provider refresh paused after rate limiting')
        if self.bytes>=self.args.max_total_download_mb*1024*1024:raise ValueError('Total download budget reached; increase --max-total-download-mb')
        try:
            per_file_size_limit_hit=False
            request=Request(url,headers={'User-Agent':'DiscoveryEvidenceScanner/1.0 (public research artifacts)','Accept':'*/*'})
            with urlopen(request,timeout=20) as response:
                final=canonical(response.geturl());size=int(response.headers.get('Content-Length') or 0)
                file_limit=int(self.args.max_download_mb*1024*1024)
                limit=int(min(file_limit,self.args.max_total_download_mb*1024*1024-self.bytes))
                if size and size>file_limit:
                    per_file_size_limit_hit=True
                    raise ValueError(f'Download size {size} exceeds per-file size limit {file_limit}')
                if size and size>limit:raise ValueError('Remaining total download budget insufficient')
                chunks=[];total=0
                while True:
                    block=response.read(min(1024*1024,limit-total+1))
                    if not block:break
                    total+=len(block);self.bytes+=len(block)
                    if total>limit:
                        per_file_size_limit_hit=limit==file_limit
                        raise ValueError('Download size limit reached' if per_file_size_limit_hit else 'Total download budget reached')
                    chunks.append(block)
                raw=b''.join(chunks);ctype=response.headers.get('Content-Type','')
            from scan_discoveries import atomic_write
            filename=key+'.bin';atomic_write(self.root/filename,raw)
            self.index[url]={'time':now,'file':filename,'status':'fetched','final_url':final,'content_type':ctype,
                             'sha256':hashlib.sha256(raw).hexdigest()};self.save()
            return raw,final,ctype,'fetched'
        except Exception as exc:
            if isinstance(exc,HTTPError) and (exc.code==429 or exc.headers.get('X-RateLimit-Remaining')=='0'):
                self.blocked.add(provider(url))
            # Retain successful old material on temporary network failure.
            if old and old.get('file') and (self.root/old['file']).exists():
                self.coverage.append({'url':url,'status':'stale_cache_after_fetch_failure','error':str(exc)})
                return (self.root/old['file']).read_bytes(),old['final_url'],old.get('content_type',''),'stale_cache'
            self.index[url]={'time':now,'status':'fetch_failed','error':repr(exc),
                             'per_file_size_limit_hit':per_file_size_limit_hit,
                             'download_limit_mb':self.args.max_download_mb};self.save()
            raise

    def associate(self,url,papers,seen=None):
        seen=seen or set()
        if url in seen:return
        seen.add(url)
        if url in self.pending:self.pending[url]['paper_ids']=sorted(set(self.pending[url]['paper_ids'])|set(papers))
        if url in self.visited:self.visited[url]['paper_ids']=sorted(set(self.visited[url]['paper_ids'])|set(papers))
        for doc in self.docs_by_root[url]:doc['paper_ids']=sorted(set(doc['paper_ids'])|set(papers))
        for child in self.children[url]:self.associate(child,papers,seen)

    def enqueue(self,item,parent=None):
        try:url=canonical(item['url'])
        except Exception as exc:
            self.coverage.append({**item,'status':'invalid_or_nonpublic_url','error':str(exc)});return
        if parent:self.children[parent].add(url)
        if url in self.visited or url in self.pending:
            if url in self.pending and item.get('relation','').startswith('bib:'):
                self.pending[url]['relation']=item['relation'];self.pending[url]['origin']=item.get('origin')
            self.associate(url,item['paper_ids']);return
        if len(self.visited)+len(self.pending)>=getattr(self.args,'max_artifact_links',2000):
            self.coverage.append({**item,'status':'link_limit'});return
        item={**item,'url':url}
        if item['depth']>self.args.max_depth:
            self.coverage.append({**item,'status':'depth_limit'});return
        self.pending[url]=item;self.queue.append(url)

    def follow_links(self,text,item,base,html_links=()):
        # Disclosure pages are terminal evidence. GitHub navigation otherwise
        # expands one reported issue into hundreds of unrelated issues/PRs.
        if re.search(r'/(?:issues|pull)/\d+|/security/advisories/|nvd\.nist\.gov/vuln/detail|cve\.org/CVERecord',base,re.I):
            return
        links=list(html_links)
        links+=re.findall(r'https?://[^\s<>\[\]{}"\),]+',text)
        links+=re.findall(r'\]\(([^\s)]+)\)',text)
        for href in dict.fromkeys(links):
            if href.startswith(('#','mailto:','javascript:')):continue
            try:
                url=urljoin(base,href).rstrip('.,;')
                urlsplit(url)
            except ValueError:
                self.coverage.append({'url':href,'status':'malformed_link_skipped','origin':base});continue
            # Follow artifact/disclosure documents, not badges, dependency homepages,
            # login buttons, social accounts or every bibliography citation.
            if re.search(r'/(?:login|signup|stargazers|network|watchers|actions|pulls)(?:/|$)',url):continue
            disclosure=bool(re.search(r'/issues/\d+|/pull/\d+|/security/advisories/|CVE-\d{4}-\d{4,}|cve\.org/CVERecord|nvd\.nist\.gov/vuln/detail',url,re.I))
            archival=bool(re.search(r'zenodo\.org/(?:records?|api/records)/|doi\.org/10\.(?:5281|6084)',url))
            if (PLATFORM.search(url) and archival) or disclosure:
                self.enqueue({'url':url,'paper_ids':item['paper_ids'],'origin':base,
                              'relation':'linked_artifact_document','depth':item['depth']+1},item['url'])
            elif RELEVANT.search(url) and PurePosixPath(urlsplit(url).path).suffix.lower() in READABLE:
                self.enqueue({'url':url,'paper_ids':item['paper_ids'],'origin':base,
                              'relation':'linked_disclosure_document','depth':item['depth']+1},item['url'])
            elif (re.search(r'^https?://github\.com/[^/]+/[^/]+/tree/[^/]+/.+',url) and RELEVANT.search(url)
                  and (not PurePosixPath(urlsplit(url).path).suffix or PurePosixPath(urlsplit(url).path).suffix.lower() in READABLE)):
                self.enqueue({'url':url,'paper_ids':item['paper_ids'],'origin':base,
                              'relation':'linked_artifact_directory','depth':item['depth']+1},item['url'])

    def document(self,raw,name,item,url,locator):
        if len(self.documents)>=self.args.max_artifact_documents:
            self.coverage.append({'url':url,'status':'document_limit','paper_ids':item['paper_ids']});return
        suffix=PurePosixPath(urlsplit(name).path.lower()).suffix
        if suffix=='.pdf' or raw.startswith(b'%PDF'):
            from pypdf import PdfReader
            reader=PdfReader(io.BytesIO(raw),strict=False)
            for page_number,page in enumerate(reader.pages,1):
                if len(self.documents)>=self.args.max_artifact_documents:
                    self.coverage.append({'url':url,'status':'document_limit','paper_ids':item['paper_ids']});break
                text=page.extract_text() or ''
                page_loc={**locator,'page':page_number,'kind':'artifact_pdf'}
                if len(text.strip())<80:
                    self.coverage.append({'url':url,'status':'artifact_pdf_page_requires_ocr_or_visual_review',
                                          'locator':page_loc,'paper_ids':item['paper_ids']})
                self.add_doc(text,url,item,page_loc)
            return
        text=raw.decode('utf-8-sig',errors='replace')
        links=[]
        if suffix in ('.html','.htm') or re.match(r'\s*<!doctype html|\s*<html',text,re.I):
            parser=PageText();parser.feed(text);text='\n'.join(parser.text);links=parser.links
        self.add_doc(text,url,item,locator)
        if suffix in ('.csv','.tsv','.json'):
            try:
                table=table_inventory(raw,name,locator)
                if table:self.tables.append({**table,'paper_ids':item['paper_ids']})
            except Exception as exc:self.coverage.append({'url':url,'status':'table_parse_failed','error':str(exc)})
        # Dataset rows commonly list thousands of third-party repositories. Those
        # are subjects of a study, not further artifacts authored by this paper.
        if suffix not in ('.csv','.tsv','.json'):
            self.follow_links(text,item,url,links)

    def add_doc(self,text,url,item,locator):
        if re.search(r'[\ud800-\udfff]',text):
            text=re.sub(r'[\ud800-\udfff]','\ufffd',text)
            self.coverage.append({'url':url,'status':'invalid_glyph_mapping_requires_visual_review'})
        digest=hashlib.sha256(text.encode()).hexdigest()
        from scan_discoveries import atomic_write
        path=self.root/(digest+'.txt');atomic_write(path,text)
        doc={'url':url,'paper_ids':list(item['paper_ids']),'text':text,
             'locator':{**locator,'text_sha256':digest,'cached_text_path':str(path)}}
        self.documents.append(doc);self.docs_by_root[item['url']].append(doc)

    def archive(self,raw,item,archive_url):
        digest=hashlib.sha256(raw).hexdigest()
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            candidates=[];mentioned=[];omitted=[]
            for entry in archive.infolist():
                if entry.is_dir() or IGNORE.search(entry.filename):continue
                if '__MACOSX' in PurePosixPath(entry.filename).parts or PurePosixPath(entry.filename).name.startswith('._'):
                    omitted.append({'member':entry.filename,'reason':'filesystem_metadata_not_evidence'});continue
                if '..' in PurePosixPath(entry.filename).parts:
                    self.coverage.append({'url':archive_url,'status':'unsafe_archive_member_skipped','member':entry.filename});continue
                if CVE.search(entry.filename):mentioned.append(entry.filename)
                if re.search(r'/(?:test_dir|fixtures|testcases)/',entry.filename,re.I):
                    omitted.append({'member':entry.filename,'reason':'test_fixture_not_discovery_report'});continue
                suffix=PurePosixPath(entry.filename).suffix.lower()
                if suffix in READABLE or PurePosixPath(entry.filename).name.lower().startswith('readme'):
                    candidates.append(entry)
            candidates.sort(key=lambda entry:(not bool(RELEVANT.search(entry.filename)),entry.file_size,entry.filename))
            uncompressed=0
            for entry in candidates:
                if len(self.docs_by_root[item['url']])>=getattr(self.args,'max_docs_per_artifact',100):
                    omitted.append({'member':entry.filename,'reason':'per_artifact_document_limit'});continue
                if len(self.documents)>=self.args.max_artifact_documents:
                    omitted.append({'member':entry.filename,'reason':'document_limit'});continue
                if entry.file_size>8*1024*1024 or uncompressed+entry.file_size>100*1024*1024:
                    omitted.append({'member':entry.filename,'reason':'uncompressed_document_size_limit'});continue
                member=archive.read(entry);uncompressed+=len(member)
                name=entry.filename.split('/',1)[-1]
                parts=urlsplit(item['url']).path.strip('/').split('/')
                url=(f'https://github.com/{parts[0]}/{parts[1]}/blob/HEAD/{name}'
                     if urlsplit(item['url']).hostname=='github.com' and len(parts)>=2 else archive_url+'#member='+name)
                locator={'kind':'artifact_archive','url':url,'archive_url':archive_url,
                         'archive_sha256':digest,'member':entry.filename,'member_sha256':hashlib.sha256(member).hexdigest()}
                try:self.document(member,name,item,url,locator)
                except Exception as exc:self.coverage.append({'url':url,'status':'document_parse_failed','error':repr(exc)})
            if mentioned:
                self.add_doc('\n'.join(mentioned),archive_url+'#cve-filenames',item,
                             {'kind':'archive_filename_inventory','url':archive_url,'archive_sha256':digest})
            self.coverage.append({'url':archive_url,'status':'archive_inspected','paper_ids':item['paper_ids'],
                'eligible_documents':len(candidates),'omitted_documents':omitted,
                'interpretation':'Repository filenames mentioning CVEs are mentions, not verified discoveries.'})

    def github_directory(self,item,api_url):
        raw,final,ctype,status=self.fetch(api_url)
        data=json.loads(raw)
        if isinstance(data,dict) and data.get('type')=='file':
            path=data.get('path','')
            if PurePosixPath(path).suffix.lower() in READABLE and data.get('download_url'):
                self.enqueue({'url':data['download_url'],'paper_ids':item['paper_ids'],'origin':api_url,
                              'relation':'repository_directory_document','depth':item['depth']+1},item['url'])
            else:self.coverage.append({'url':api_url,'status':'unsupported_repository_file','path':path})
            return status
        if not isinstance(data,list):raise ValueError('GitHub directory unavailable: '+str(data.get('message','not a file listing') if isinstance(data,dict) else type(data).__name__))
        selected=0
        for entry in data:
            path=entry.get('path','');suffix=PurePosixPath(path).suffix.lower()
            if IGNORE.search(path):continue
            if entry.get('type')=='dir' and RELEVANT.search(path):
                href=entry.get('url')
            elif entry.get('type')=='file' and suffix in READABLE and RELEVANT.search(path):
                href=entry.get('download_url')
            else:continue
            if href:
                selected+=1
                self.enqueue({'url':href,'paper_ids':item['paper_ids'],'origin':api_url,
                              'relation':'repository_directory_document','depth':item['depth']+1},item['url'])
        self.coverage.append({'url':api_url,'status':'repository_directory_inspected','entries':len(data),
                              'selected_entries':selected,'paper_ids':item['paper_ids']})
        return status

    def process(self,item):
        url=item['url'];u=urlsplit(url);parts=u.path.strip('/').split('/')
        record={'url':url,'paper_ids':list(item['paper_ids']),'origin':item.get('origin'),'relation':item.get('relation')}
        self.visited[url]=record
        try:
            if u.hostname in ('github.com','bitbucket.org') and len(parts)==2:
                owner,repo=parts
                if item.get('relation') in ('pdf_artifact_context','pdf_link_unverified'):
                    readme=(f'https://raw.githubusercontent.com/{owner}/{repo}/HEAD/README.md' if u.hostname=='github.com'
                            else f'https://bitbucket.org/{owner}/{repo}/raw/HEAD/README.md')
                    raw,final,ctype,status=self.fetch(readme)
                    self.document(raw,'README.md',item,final,{'kind':'pdf_linked_repository_readme','url':final})
                    record.update(status='pdf_link_readme_only',fetch_status=status)
                    self.coverage.append(record)
                    return
                archive_url=(f'https://codeload.github.com/{owner}/{repo}/zip/HEAD' if u.hostname=='github.com'
                             else f'https://bitbucket.org/{owner}/{repo}/get/HEAD.zip')
                try:
                    raw,final,ctype,status=self.fetch(archive_url);self.archive(raw,item,final)
                    record.update(status=status,sha256=hashlib.sha256(raw).hexdigest())
                except Exception as exc:
                    self.coverage.append({**record,'status':'archive_unavailable','error':repr(exc)})
                    if u.hostname=='github.com':
                        self.enqueue({'url':f'https://api.github.com/repos/{owner}/{repo}/contents',
                                      'paper_ids':item['paper_ids'],'origin':url,
                                      'relation':'repository_directory_fallback','depth':item['depth']},url)
                    readme=(f'https://raw.githubusercontent.com/{owner}/{repo}/HEAD/README.md' if u.hostname=='github.com'
                            else f'https://bitbucket.org/{owner}/{repo}/raw/HEAD/README.md')
                    raw,final,ctype,status=self.fetch(readme)
                    self.document(raw,'README.md',item,final,{'kind':'artifact_text','url':final})
                    record.update(status='readme_only_archive_unavailable',fetch_status=status)
            elif u.hostname=='github.com' and len(parts)>=5 and parts[2]=='tree':
                api_url=f'https://api.github.com/repos/{parts[0]}/{parts[1]}/contents/'+ '/'.join(parts[4:])+'?ref='+quote(parts[3],safe='')
                record.update(status='repository_directory_read',fetch_status=self.github_directory(item,api_url))
            elif u.hostname=='api.github.com' and len(parts)>=4 and parts[0]=='repos' and parts[3]=='contents':
                record.update(status='repository_directory_read',fetch_status=self.github_directory(item,url))
            elif u.hostname=='zenodo.org' and re.search(r'/records/\d+',u.path):
                ident=re.search(r'/records/(\d+)',u.path)[1]
                raw,final,ctype,status=self.fetch('https://zenodo.org/api/records/'+ident)
                data=json.loads(raw);meta=data.get('metadata',{})
                self.document(meta.get('description','').encode(),'description.html',item,url,{'kind':'zenodo_metadata','url':url})
                for file in data.get('files',[]):
                    name=file.get('key','');ext=PurePosixPath(name).suffix.lower()
                    if ext in READABLE|{'.zip'}:
                        href=file.get('links',{}).get('content') or file.get('links',{}).get('self')
                        if href:self.enqueue({'url':href,'paper_ids':item['paper_ids'],'origin':url,'relation':'zenodo_file','depth':item['depth']+1},url)
                    else:self.coverage.append({'url':url,'status':'unsupported_record_file','filename':name,'paper_ids':item['paper_ids']})
                record.update(status=status)
            elif u.hostname=='figshare.com' and re.search(r'/articles/(?:[^/]+/)*(\d+)',u.path):
                ident=re.findall(r'/([0-9]+)',u.path)[0]
                raw,final,ctype,status=self.fetch('https://api.figshare.com/v2/articles/'+ident)
                data=json.loads(raw)
                self.document(data.get('description','').encode(),'description.html',item,url,{'kind':'figshare_metadata','url':url})
                for file in data.get('files',[]):
                    name=file.get('name','')
                    if PurePosixPath(name).suffix.lower() in READABLE|{'.zip'} and file.get('download_url'):
                        self.enqueue({'url':file['download_url'],'paper_ids':item['paper_ids'],'origin':url,
                                      'relation':'figshare_file','depth':item['depth']+1},url)
                    else:self.coverage.append({'url':url,'status':'unsupported_record_file','filename':name,'paper_ids':item['paper_ids']})
                record.update(status=status)
            else:
                fetch_url=url
                if u.hostname=='github.com' and len(parts)>4 and parts[2]=='blob':
                    fetch_url='https://raw.githubusercontent.com/'+parts[0]+'/'+parts[1]+'/'+ '/'.join(parts[3:])
                raw,final,ctype,status=self.fetch(fetch_url)
                if raw.startswith(b'PK\x03\x04'):self.archive(raw,item,final)
                else:self.document(raw,unquote(u.path),item,final,{'kind':'artifact_text','url':final})
                record.update(status=status)
        except Exception as exc:record.update(status='unavailable_or_limited',error=repr(exc))
        self.coverage.append(record)

    def crawl(self,seeds):
        for seed in sorted(seeds,key=lambda s:not s.get('relation','').startswith('bib:')):self.enqueue(seed)
        count=0
        while self.queue:
            url=self.queue.popleft();item=self.pending.pop(url)
            if len(self.documents)>=self.args.max_artifact_documents:
                self.coverage.append({**item,'status':'document_limit'});continue
            count+=1
            print(f'Artifact [{count}; {len(self.queue)} queued] {url}',flush=True)
            self.process(item)
        from scan_discoveries import save_json
        save_json(self.args.output/'artifact_tables.json',self.tables)
        return self.documents,self.coverage
