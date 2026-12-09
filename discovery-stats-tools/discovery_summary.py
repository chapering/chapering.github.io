"""Reconcile paper-level discovery outcomes without counting study populations."""
from collections import defaultdict
import hashlib
import html
import json
import os
from pathlib import Path, PureWindowsPath, PurePosixPath
import re

from evidence import CVE, NUM, count_value, normalize
from measured_findings import measured_findings

STAGES = ('found', 'confirmed', 'fixed')
SCHEMA_VERSION = 1
METRICS = {}
for prefix, label, unit in (
    ('zero_days', 'Zero-days', 'bugs/vulnerabilities'),
    ('zero_day_bad_patches', 'Zero-day bad patches', 'patches'),
    ('vulnerability_projects', 'Projects with vulnerabilities', 'projects'),
    ('bad_patch_projects', 'Projects with zero-day bad patches', 'projects'),
    ('privacy_issues', 'Privacy issues', 'issues'),
    ('privacy_apps', 'Apps with privacy findings', 'apps'),
    ('privacy_developers', 'Developers/organizations with privacy findings', 'developers/organizations'),
    ('security_privacy_implications', 'Potential security/privacy implications', 'implications'),
    ('security_privacy_unique_implications', 'Unique security/privacy implications', 'unique implications'),
    ('security_privacy_individual_implications', 'Security/privacy implication occurrences', 'occurrences'),
    ('privacy_leak_sources', 'Data-leakage sources', 'sources'),
    ('exposed_api_keys', 'Exposed API keys', 'keys'),
    ('privacy_apis', 'APIs with privacy-policy deficiencies', 'APIs'),
    ('known_vulnerability_occurrences', 'Known-library vulnerability occurrences', 'occurrences'),
    ('vulnerable_websites', 'Websites using vulnerable libraries', 'websites'),
    ('inter_app_risk_pairs', 'App pairs with communication risks', 'app pairs'),
):
    for stage in STAGES:
        METRICS[prefix + '_' + stage] = {'label':label + ' ' + stage, 'unit':unit,
            'category':'privacy' if prefix.startswith('privacy') else 'vulnerability'}
METRICS.update({
    'cves_assigned':{'label':'CVEs assigned', 'unit':'CVEs', 'category':'vulnerability'},
    'privacy_apps_disclosed':{'label':'Apps receiving responsible disclosure', 'unit':'apps', 'category':'privacy'},
    'privacy_developers_disclosed':{'label':'Developers receiving responsible disclosure', 'unit':'developers/organizations', 'category':'privacy'},
    'measurement_functionality_differences':{'label':'Functionality differences examined','unit':'differences','category':'measurement','aggregate':False},
    'measurement_implication_categories':{'label':'Security/privacy concern categories','unit':'categories','category':'measurement','aggregate':False},
})
N = r'(?P<n>' + NUM + ')'
NOVEL = r'(?:previously\s+(?:unknown|undiscovered|unreported|unrecognized)|new(?:ly\s+(?:found|discovered|identified))?|unknown|zero[ -]?day|0[ -]?day)'
MOD = r'(?:(?:[a-z-]+,?\s+){0,5}?)'
BUG = r'(?:vulnerabilit(?:y|ies)(?:\s+cases)?|bugs?|security\s+flaws?|zero-days?)'
DISCOVERY = re.compile(N + r'\s+' + NOVEL + r'[,\s]+' + r'(?P<mod>' + MOD + ')' + r'(?P<entity>' + BUG + r')\b', re.I)
STATUS_COUNT = re.compile(N + r'\s+(?:(?:of\s+(?:them|which|these)|have|has|had|having|were|was|are|is|been|already|also|new|vulnerabilities|bugs|mutually|agreed|upon|and)\s+){0,12}'
                          r'(?P<stage>confirmed|acknowledged|fixed|patched|resolved)\b', re.I)
CVE_COUNT = re.compile(N + r'\s+(?:new\s+)?CVEs?\s+(?:(?:have|has|were|was|been|already)\s+){0,4}assigned\b|'
                       r'(?:assigned|obtained|received)\s+(?P<pre>' + NUM + r')\s+(?:new\s+)?CVEs?\b', re.I)
OWN = re.compile(r'\bwe\s+(?:(?:have|also|successfully|manually|in\s+total)\s+){0,3}(?:find|found|discover|identified|identify|uncover|reveal|detect|report)|'
                 r'\bour\s+(?:experiments|evaluation|analysis|results|approach|tool|technique|study)\b|'
                 r'\b(?:has|have|enabled|enables)\s+(?:found|revealed|detected|identified|the\s+discovery|discovery)|'
                 r'\b[A-Z][\w-]{3,}\s+(?:(?:has|also|effectively)\s+){0,2}(?:finds|found|identified|uncovers|detected|revealed|enabled)', re.I)
PRIOR = re.compile(r'prior\s+(?:work|studies)|previous\s+(?:work|studies)|related\s+work|for\s+example|e\.g\.|\[\s*\d+(?:[, -]\d+)*\s*\].{0,15}(?:found|identified|discovered)', re.I)
POPULATION = re.compile(r'(?:evaluat\w*|benchmark\w*|train\w*|dataset\w*|corpus|inject\w*|synthetic)\s+(?:on|of|with|against|contains?|compris\w*)?\s*$', re.I)
ISSUE = r'(?:privacy\s+(?:issues?|violations?|risks?|leaks?|problems?)|(?:data|information)\s+leaks?|privacy\s+non-compliance(?:\s+issues?)?)'
PRIVACY_COUNT = re.compile(N + r'\s+(?P<mod>' + MOD + r')(?P<entity>' + ISSUE + r')\b', re.I)
ENTITY_COUNT = re.compile(N + r'\s+(?:(?:unique|different|affected|vulnerable|real-world|software|mobile)\s+){0,3}'
                          r'(?P<entity>projects?|repositories|apps?|applications?|developers?(?:\s+or\s+companies)?|companies|vendors?)\b', re.I)
FOUND_ACTION = re.compile(r'found|find|discover|identified|uncover|reveal|detect', re.I)


def sentences(text):
    text = normalize(text)
    text = re.sub(r'unknown(?=cross|vulnerabilit|bugs)', 'unknown ', text, flags=re.I)
    # Do not split decimal numbers or CVE IDs. Keep sentences short enough for
    # attribution checks rather than borrowing "we" from a whole PDF page.
    return [s.strip() for s in re.split(r'(?<=[.!?])\s+(?=[A-Z\u2022])|\s*\u2022\s*', text) if s.strip()]


def stage_word(word):
    return 'confirmed' if word.lower() in ('confirmed', 'acknowledged', 'validated') else 'fixed'


def source_rank(locator, quote):
    section = locator.get('section', '')
    if locator.get('kind') == 'pdf':
        if locator.get('page', 999) <= 3:
            return 30
        if re.search(r'discussion|conclusion|abstract|introduction', section, re.I):
            return 25
        return 15
    return 10


def source_link(locator):
    if locator.get('path'):
        path = locator['path']
        mount=re.match(r'^/mnt/([A-Za-z])/(.*)',path)
        if re.match(r'^[A-Za-z]:[\\/]',path):file_path=PureWindowsPath(path)
        elif mount and os.name=='nt':file_path=PureWindowsPath(mount[1].upper()+':/'+mount[2])
        elif path.startswith('/'):file_path=PurePosixPath(path)
        else:file_path=Path(path).absolute()
        return file_path.as_uri() + '#page=' + str(locator.get('page', 1))
    return locator.get('url', '')


def section_name(text, page_number):
    headings = re.findall(r'(?im)^\s*(?:\d+(?:\.\d+)*\.?|[IVX]+\.)?\s*(Abstract|Introduction|Discussion|Conclusion[s]?|Ethical Considerations)\s*$', text)
    return headings[-1].lower() if headings else ('opening_pages' if page_number <= 3 else 'body')


class SummaryBuilder:
    def __init__(self, data):
        self.data = data
        self.observations = []
        self.evidence = {}
        self.cve_evidence = defaultdict(lambda:defaultdict(set))
        self.patch_cve_evidence = defaultdict(lambda:defaultdict(set))
        self.rejected=defaultdict(list)
        for claim in data['claims']:
            if claim['review_status']=='reviewed_rejected':
                for paper in claim.get('paper_ids',[]):self.rejected[paper].append(normalize(claim['quote']))
        self.pending_stages=[]
        self.pending_tables=[]
        self.pending_privacy_subsets=[]
        self.measurements=[]
        self.privacy_papers={paper for paper,meta in data['papers'].items()
                             if re.search(r'privacy|data leak', ' '.join(meta.get('titles',[])),re.I)}

    def add(self, paper, metric, value, quote, locator, basis, status='automatic_summary', scope='Paper-reported outcome',
            rank=None, components=None, bound='exact', cohort_signature=None):
        if metric not in METRICS or not isinstance(value, int) or value < 0:
            return
        clean=normalize(quote)
        if any(rejected in clean or clean in rejected for rejected in self.rejected[paper]):return
        evidence_key = json.dumps([paper, quote, locator], sort_keys=True, ensure_ascii=False)
        ident = 'summary-' + hashlib.sha256(evidence_key.encode()).hexdigest()[:24]
        self.evidence[ident] = {'id':ident, 'paper_id':paper, 'quote':quote, 'locator':locator,
                              'source_url':source_link(locator)}
        self.observations.append({'paper_id':paper, 'metric':metric, 'value':value,
            'unit':METRICS[metric]['unit'], 'scope':scope, 'basis':basis, 'review_status':status,
            'bound':bound,
            'cohort_signature':cohort_signature,
            'rank':100 if status == 'source_reviewed' else (source_rank(locator, quote) if rank is None else rank),
            'evidence_ids':[ident], 'components':components or []})
        return ident

    def cves(self, paper, quote, locator, attributable=False, bad_patched=False):
        ids = {f'CVE-{m[1]}-{m[2]}' for m in CVE.finditer(quote)}
        if not ids or not attributable:
            return
        if not bad_patched and re.search(r'known\s+vulnerabilities|existing\s+(?:CVEs?|vulnerabilities)|related\s+work',quote,re.I):return
        clean=normalize(quote)
        if any(rejected in clean or clean in rejected for rejected in self.rejected[paper]):return
        ident = 'summary-' + hashlib.sha256(json.dumps([paper,quote,locator], sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:24]
        self.evidence[ident] = {'id':ident, 'paper_id':paper, 'quote':quote, 'locator':locator, 'source_url':source_link(locator)}
        for cve in ids:
            target=self.patch_cve_evidence if bad_patched else self.cve_evidence
            target[paper][cve].add(ident)

    def parse(self, text, locator, papers):
        for measured in measured_findings(text,any(p in self.privacy_papers for p in papers)):
            for paper in papers:
                quote=measured['quote']
                if any(rejected in quote or quote in rejected for rejected in self.rejected[paper]):continue
                ident='summary-'+hashlib.sha256(json.dumps([paper,quote,locator],sort_keys=True,ensure_ascii=False).encode()).hexdigest()[:24]
                self.evidence[ident]={'id':ident,'paper_id':paper,'quote':quote,'locator':locator,'source_url':source_link(locator)}
                self.measurements.append({**measured,'paper_id':paper,'evidence_ids':[ident]})
                key=measured['key']
                if key in METRICS:
                    self.add(paper,key,measured['value'],quote,locator,'Author-reported measurement; developer confirmation is a separate stage',scope=measured['scope'],cohort_signature=measured.get('cohort_signature'))
                elif key in ('privacy_risk_apps','privacy_gdpr_skills'):
                    self.add(paper,'privacy_apps_found',measured['value'],quote,locator,'Measured affected apps/voice applications; not developer confirmations',scope=measured['scope'])
        parts = sentences(text)
        self.parse_project_tables(text,locator,papers)
        self.parse_patch_table(text,locator,papers)
        for index, sentence in enumerate(parts):
            # Citations and synthetic-data descriptions remain in the ledger,
            # but cannot become headline discovery statistics automatically.
            if len(sentence) > 2600:
                continue
            own = bool(OWN.search(sentence))
            previous = parts[index-1] if index else ''
            following = parts[index+1:index+3]
            patched_subset=re.search(N+r'\s+cases\s+(?:(?:have|has|were|been|already|confirmed|and)\s+){0,8}(?:patched|fixed)\b',sentence,re.I)
            if patched_subset and re.search(r'Google|developers?|maintainers?|security team',sentence,re.I):
                for paper in papers:self.pending_privacy_subsets.append((paper,count_value(patched_subset['n']),sentence,locator))
            if (re.search(r'\b(?:bugs|vulnerabilities)\b',sentence,re.I) and re.search(r'developers?|vendors?',sentence,re.I)
                and re.search(r'confirmed|acknowledged|fixed|patched',sentence,re.I) and not PRIOR.search(sentence)):
                for paper in papers:self.pending_stages.append((paper,sentence,locator))
            novelty = list(DISCOVERY.finditer(sentence))
            if novelty and own:
                usable = []
                for match in novelty:
                    before = sentence[max(0,match.start()-100):match.start()]
                    if (POPULATION.search(before) or PRIOR.search(sentence)
                        or not (FOUND_ACTION.search(before) or re.match(r'\s+(?:discovered|found|detected|identified)\s+by\b',sentence[match.end():],re.I))
                        or re.search(r'initially developed|prior work|previous (?:study|paper)|research prototype',sentence,re.I)):
                        continue
                    usable.append(match)
                if usable:
                    quote = ' '.join([sentence] + following)
                    # Multilingual and single-language are explicitly disjoint;
                    # do not add arbitrary counts from different paragraphs.
                    multi = [m for m in usable if re.search(r'multilingual|multi-language',m['mod'],re.I)]
                    single = [m for m in usable if re.search(r'single-language|monolingual',m['mod'],re.I)]
                    elliptical_single = re.search(r'\band\s+(?P<n>'+NUM+r')\s+(?:new\s+)?single-language\s+ones\b',sentence,re.I)
                    if multi and single and len(usable) == 2:
                        values = [count_value(m['n']) for m in usable]
                        found = sum(values)
                        basis = 'Explicitly disjoint multilingual + single-language counts; user definition of zero-day'
                        components = values
                    elif len(usable)==1 and multi and elliptical_single:
                        values=[count_value(multi[0]['n']),count_value(elliptical_single['n'])]
                        found=sum(values);components=values
                        basis='Explicit multilingual and single-language counts; user definition of zero-day'
                    elif len(usable) == 1:
                        found = count_value(usable[0]['n']);components=[]
                        basis = 'Explicit new/unknown bug or vulnerability; user definition of zero-day'
                    else:
                        found = None
                    for paper in papers:
                        if found is not None:
                            self.add(paper,'zero_days_found',found,quote,locator,basis,components=components)
                        self.parse_stages(sentence + ' ' + ' '.join(s for s in following if re.search(r'confirm|fixed|patch|assign',s,re.I)),
                                          quote,locator,paper,'zero_days')
                        self.parse_projects(sentence,quote,locator,paper,'vulnerability_projects')
                        self.parse_cve_counts(quote,locator,paper)
            # Bad patches are a subset of zero-days, never an extra additive total.
            patch = re.search(r'(?P<n>' + NUM + r')\s+(?:(?:manifestly|faulty|bad|CVE|security|zero-day)\s+){1,5}patch(?:es)?',sentence,re.I)
            if patch and own and re.search(r'zero.day|remain\s+unfixed|still.{0,12}(?:live|exploitable)',sentence,re.I):
                quote = ' '.join([sentence]+following)
                for paper in papers:
                    value = count_value(patch['n'])
                    self.add(paper,'zero_day_bad_patches_found',value,quote,locator,'Explicit still-live/zero-day bad patches')
                    self.add(paper,'zero_days_found',value,quote,locator,'Zero-day bad patches are a subset of zero-days')
                    self.parse_stages(quote,quote,locator,paper,'zero_day_bad_patches')
                    self.parse_stages(quote,quote,locator,paper,'zero_days')
                    self.parse_projects(sentence,quote,locator,paper,'bad_patch_projects')
                    self.parse_projects(sentence,quote,locator,paper,'vulnerability_projects')
                    self.parse_cve_counts(quote,locator,paper)
            privacy = list(PRIVACY_COUNT.finditer(sentence))
            if privacy and own and FOUND_ACTION.search(sentence):
                for match in privacy:
                    if POPULATION.search(sentence[max(0,match.start()-80):match.start()]):continue
                    before=sentence[max(0,match.start()-100):match.start()]
                    actions=list(FOUND_ACTION.finditer(before))
                    if not actions or re.search(r'\d',before[actions[-1].end():]):continue
                    if re.match(r'\s+types?\b',sentence[match.end():],re.I):continue
                    quote = ' '.join([sentence]+following)
                    for paper in papers:
                        self.add(paper,'privacy_issues_found',count_value(match['n']),quote,locator,'Explicit count of privacy issues/leaks')
                        self.parse_stages(quote,quote,locator,paper,'privacy_issues')
            leak_cases=re.search(N+r'\s+(?:exploitable\s+)?cases\s+of\s+(?:(?:such|this)\s+kind\s+of\s+)?(?:data\s+leak|Leak\w*)',sentence,re.I)
            if leak_cases and own and FOUND_ACTION.search(sentence[:leak_cases.start()]):
                quote=' '.join([sentence]+following)
                for paper in papers:
                    self.add(paper,'privacy_issues_found',count_value(leak_cases['n']),quote,locator,'Explicit exploitable data-leak cases')
                    self.parse_stages(quote,quote,locator,paper,'privacy_issues')
            policy_subset=re.search(N+r'\s+of\s+them\s+(?:are\s+)?(?:about\s+)?privacy\s+(?:issues|non-compliance|violations)',sentence,re.I)
            policy_context=previous+' '+sentence[:policy_subset.start()] if policy_subset else ''
            if policy_subset and re.search(r'violations',policy_context,re.I) and OWN.search(policy_context) and not PRIOR.search(policy_context):
                for paper in papers:
                    self.add(paper,'privacy_issues_found',count_value(policy_subset['n']),previous+' '+sentence,locator,
                             'Explicit privacy-policy violation subset; not a count of distinct apps')
            # Entity stages are local to their own clause. Never reinterpret
            # "12 developers confirmed" as 12 confirmed issues.
            privacy_context = bool(re.search(r'privacy|data leak|personal data|sensitive data',sentence+' '+previous,re.I)) or any(paper in self.privacy_papers for paper in papers)
            if privacy_context and (own or re.search(r'our (?:reports|findings)|responsible disclosure',sentence,re.I)):
                for paper in papers:
                    self.parse_privacy_entities(sentence,previous,locator,paper)
            # IDs need an explicit discovery/assignment context, not a bibliography.
            if CVE.search(sentence) and (CVE_COUNT.search(sentence) or (novelty and own)) and not PRIOR.search(sentence):
                for paper in papers:
                    attributable=own or bool(re.search(r'\b\w+\s+got\s+\d+\s+CVEs?',sentence,re.I))
                    self.cves(paper,sentence,locator,attributable)
                    if attributable:self.parse_cve_counts(sentence,locator,paper)
            if own and re.search(r'\breported\b.{0,160}\bassigned\s+a\s+CVE',sentence,re.I) and CVE.search(sentence):
                for paper in papers:
                    self.add(paper,'cves_assigned',1,sentence,locator,'One explicitly assigned CVE in the author report')
                    self.cves(paper,sentence,locator,True)
            if (str(locator.get('kind','')).startswith('artifact') and re.search(r'\bStatus\b',sentence,re.I)
                and re.search(r'\bPoC\b|\bIssue\s+https?://',sentence,re.I) and re.search(r'CVE\s+assigned',sentence,re.I)):
                for paper in papers:self.cves(paper,sentence,locator,True)
            if own and not PRIOR.search(sentence) and re.search(r'(?:identified|found|discover\w*|detect\w*)\s+vulnerabilities\s+in\s+',sentence,re.I):
                for paper in papers:self.parse_projects(sentence,sentence,locator,paper,'vulnerability_projects')

    def parse_stages(self, text, quote, locator, paper, prefix):
        for match in STATUS_COUNT.finditer(text):
            # A number preceding a different unit is not an issue count.
            before = text[max(0,match.start()-70):match.start()]
            after = text[match.end():match.end()+65]
            if re.search(r'\b(?:developers|companies|apps|projects|repositories)\b',match.group(),re.I):continue
            if re.match(r'\s+(?:apps?|applications?|developers?|companies|projects?)\b',after,re.I):continue
            if re.search(r'not\s+$',before,re.I):continue
            if re.search(r'(?:developers|companies|organizations)\b[^.;]{0,50}$',before,re.I):continue
            self.add(paper,prefix+'_'+stage_word(match['stage']),count_value(match['n']),quote,locator,
                     'Explicit confirmation/fix count in the discovery statement')
        if re.search(r'developers?|vendors?',text,re.I):
            for match in re.finditer(r'\b(?P<stage>confirmed|acknowledged|fixed|patched)\s+(?P<n>'+NUM+r')\b',text,re.I):
                after=text[match.end():match.end()+30]
                if re.match(r'\s+(?:apps?|developers?|projects?|companies)\b',after,re.I):continue
                self.add(paper,prefix+'_'+stage_word(match['stage']),count_value(match['n']),quote,locator,
                         'Explicit developer confirmation/fix count for the newly discovered cohort')

    def parse_projects(self, sentence, quote, locator, paper, prefix):
        for match in re.finditer(r'(?:related\s+to|across|in)\s+(?P<n>'+NUM+r')\s+(?:of\s+(?:our|the)\s+)?(?:real-world\s+)?(?:subjects|benchmarks)\b',sentence,re.I):
            self.add(paper,prefix+'_found',count_value(match['n']),quote,locator,'Explicit affected subjects/benchmarks in the discovery cohort')
        for match in ENTITY_COUNT.finditer(sentence):
            if not re.search(r'project|repositor',match['entity'],re.I):continue
            before = sentence[max(0,match.start()-90):match.start()]
            if re.search(r'analy[sz]|studied|evaluat|benchmark|dataset',before,re.I):continue
            start=max(sentence.rfind(';',0,match.start()),sentence.rfind(',',0,match.start()))+1
            nearby=sentence[max(start,match.start()-70):match.start()]
            stage = 'fixed' if re.search(r'\b(?:fixed|patched)\b',nearby,re.I) else 'confirmed' if re.search(r'\bconfirmed\b',nearby,re.I) else 'found'
            self.add(paper,prefix+'_'+stage,count_value(match['n']),quote,locator,'Explicit projects in the discovery clause')

    def parse_project_tables(self,text,locator,papers):
        clean=normalize(text)
        caption=re.search(r'Table\s+\d+(?:\.\d+)?\s*:\s*[^:]{0,180}?(?:new\s+vulnerabilities|vulnerabilities\s+(?:discovered|detected))',clean,re.I)
        if not caption:return
        block=clean[caption.start():]
        header=re.search(r'(?:Benchmark|Subject)\s+(?P<columns>(?:#[A-Za-z]+\s+){3,10})',block,re.I)
        if not header:return
        columns=re.findall(r'#([A-Za-z]+)',header['columns'])
        lower=[name.lower() for name in columns]
        if not {'fixed','confirmed','pending'}<=set(lower):return
        body=block[header.end():]
        body=re.split(r'\bSummary\b|\bTotal\b',body,maxsplit=1)[0]
        pattern=r'(?P<name>[A-Za-z][A-Za-z ._-]{0,35}?)\s+(?P<counts>\d+(?:\s+\d+){'+str(len(columns)-1)+r'})(?!\s+\d)'
        rows=[]
        for match in re.finditer(pattern,body):
            counts=list(map(int,match['counts'].split()))
            rows.append({'name':match['name'].strip(),**dict(zip(lower,counts))})
        if not rows or len(rows)>100:return
        quote=block[:header.end()+len(body)]
        for paper in papers:self.pending_tables.append((paper,quote,locator,rows))

    def parse_patch_table(self,text,locator,papers):
        lines=text.splitlines()
        clean=normalize(text)
        if not re.search(r'zero.day bad patches.{0,120}confirmed by (?:maintainers|developers)',clean,re.I):return
        start=next((i for i,line in enumerate(lines) if re.search(r'Bad-patched CVE\s+Bug Type\s+Project',line,re.I)),None)
        if start is None:return
        rows=[]
        for line in lines[start+1:]:
            match=re.fullmatch(r'\s*(CVE-\d{4}-\d{4,})\s+.+?\s+([A-Za-z][\w.-]*)\s*',line)
            if not match:break
            rows.append((match[1],match[2]))
        if not rows:return
        quote=normalize('\n'.join(lines[max(0,start-4):start+1+len(rows)]))
        names=sorted({name for _,name in rows})
        for paper in papers:
            self.cves(paper,quote,locator,True,bad_patched=True)
            for prefix in ('bad_patch_projects','vulnerability_projects'):
                self.add(paper,prefix+'_confirmed',len(names),quote,locator,
                         'Distinct public maintainer-confirmed projects in the zero-day bad-patch table: '+', '.join(names),rank=25)

    def parse_cve_counts(self, quote, locator, paper):
        for match in CVE_COUNT.finditer(quote):
            number = match['n'] or match['pre']
            self.add(paper,'cves_assigned',count_value(number),quote,locator,'Explicit CVE assignment count')
        # "1 assigned a new CVE" names one assignment, not a corpus of old CVEs.
        for match in re.finditer(N + r'\s+(?:(?:has|have|was|were|been)\s+)*assigned\s+(?:a\s+)?new\s+CVE\b',quote,re.I):
            self.add(paper,'cves_assigned',count_value(match['n']),quote,locator,'Explicit new CVE assignment')
        for sentence in sentences(quote):
            if not re.search(r'known vulnerabilities|existing (?:CVE|vulnerabilit)|benchmark|Table\s+\d',sentence,re.I):
                self.cves(paper,sentence,locator,bool(CVE_COUNT.search(sentence)))

    def parse_privacy_entities(self, sentence, previous, locator, paper):
        subset=re.search(r'(?P<n>'+NUM+r')\s+of\s+(?:the\s+)?'+NUM+r'\s+(?:apps|applications)\b',sentence,re.I)
        if subset and OWN.search(sentence) and re.search(r'privacy|policy|declar|sensitive|personal',sentence,re.I):
            self.add(paper,'privacy_apps_found',count_value(subset['n']),sentence,locator,'Explicit affected-app numerator, not the study denominator')
        for match in ENTITY_COUNT.finditer(sentence):
            entity = match['entity'].lower()
            if re.search(r'projects?|repositories',entity):continue
            prefix = 'privacy_apps' if re.search(r'app|application',entity) else 'privacy_developers'
            if subset and prefix=='privacy_apps' and subset.start()<=match.start()<subset.end():continue
            after = sentence[match.end():match.end()+260]
            before = sentence[max(0,match.start()-110):match.start()]
            if re.search(r'user study|survey|participants?|studied|collected|sampled',before,re.I):continue
            if re.search(r'confirm|acknowledg',after,re.I):stage='confirmed'
            elif re.search(r'fixed|patched|resolved',after,re.I):stage='fixed'
            elif re.search(r'disclos',before,re.I):stage='disclosed'
            elif (re.search(r'viola|privacy.{0,35}(?:issues?|mismatch)|not.{0,20}(?:privacy|declar)|without.{0,35}(?:policy|declar)',after,re.I)
                  and FOUND_ACTION.search(before)):
                stage='found'
            else:continue
            quote = previous+' '+sentence if 'privacy' not in sentence.lower() else sentence
            self.add(paper,prefix+'_'+stage,count_value(match['n']),quote.strip(),locator,'Explicit affected entity count, not an issue count')
            if prefix=='privacy_developers' and stage=='confirmed':
                follow=re.search(N+r'\s+(?:(?:have|has|already|also)\s+)*(?:fixed|patched|resolved)\b',after,re.I)
                if follow:
                    self.add(paper,'privacy_developers_fixed',count_value(follow['n']),quote.strip(),locator,
                             'Fixing developer/organization subset; not a count of issues')

    def reviewed(self):
        for claim in self.data['claims']:
            if claim['review_status'] != 'reviewed_accepted':continue
            for paper in claim['paper_ids']:
                metrics = claim['metrics']
                novel = bool(DISCOVERY.search(claim['quote']) or re.search(r'zero.day|new vulnerabilit|unknown.{0,35}vulnerabilit',claim['quote'],re.I))
                for metric in metrics:
                    name = metric['metric'];target=None
                    if name in METRICS:target=name
                    aliases = {'new_vulnerabilities_found':'zero_days_found',
                        'new_cves_assigned':'cves_assigned',
                        'zero_day_bad_patches_developer_confirmed':'zero_day_bad_patches_confirmed',
                        'projects_with_zero_day_bad_patches':'bad_patch_projects_found',
                        'apps_with_disclosure_mismatch':'privacy_apps_found',
                        'apps_in_responsible_disclosure':'privacy_apps_disclosed',
                        'apps_with_developer_confirmation':'privacy_apps_confirmed',
                        'developers_or_companies_confirming':'privacy_developers_confirmed',
                        'developers_or_companies_fixing':'privacy_developers_fixed'}
                    target = aliases.get(name,target)
                    if novel and name in ('vulnerabilities_developer_confirmed','vulnerabilities_confirmed','vulnerabilities_fixed'):
                        target='zero_days_'+('fixed' if name.endswith('fixed') else 'confirmed')
                    if target:
                        self.add(paper,target,metric['value'],claim['quote'],claim['locator'],
                            metric.get('basis','author_reported')+'; '+metric.get('scope',''),
                            'source_reviewed',metric.get('scope','Paper-reported outcome'))
                        if target.startswith('zero_day_bad_patches_'):
                            self.add(paper,target.replace('zero_day_bad_patches_','zero_days_'),metric['value'],claim['quote'],claim['locator'],
                                     'Zero-day bad patches are a subset of zero-days','source_reviewed',metric.get('scope',''))
                        if target.startswith('bad_patch_projects_'):
                            self.add(paper,target.replace('bad_patch_projects_','vulnerability_projects_'),metric['value'],claim['quote'],claim['locator'],
                                     'Projects with zero-day bad patches are affected projects','source_reviewed',metric.get('scope',''))
                multi = [m for m in metrics if m['metric']=='new_multilingual_vulnerabilities_found']
                single = [m for m in metrics if m['metric']=='new_single_language_vulnerabilities_found']
                if len(multi)==len(single)==1:
                    values=[multi[0]['value'],single[0]['value']]
                    self.add(paper,'zero_days_found',sum(values),claim['quote'],claim['locator'],
                        'Sum of explicitly disjoint multilingual and single-language vulnerabilities; user definition of zero-day',
                        'source_reviewed','All new vulnerabilities in the two disjoint language categories',components=values)

    def build(self):
        self.reviewed()
        # Only combine subgroups when a complete partition is stated and its
        # counts reconcile with the explicitly reported study population.
        partitions=[('privacy_policy_deficient_apis','APIs with privacy-policy deficiencies','APIs',
            ('privacy_api_no_website','privacy_api_no_policy_link','privacy_api_broken_policy_link','privacy_incomplete_policy_apis'),
            'privacy_sensitive_apis_examined','privacy_api_complete_policy','privacy_apis_found'),
            ('privacy_policy_deficient_apps','Apps with missing/incomplete privacy policies','apps',
            ('privacy_apps_missing_policy','privacy_apps_incomplete_policy'),
            'privacy_data_collecting_apps_examined','privacy_apps_complete_policy','privacy_apps_found')]
        for paper in self.data['papers']:
            items=defaultdict(list)
            for item in self.measurements:
                if item['paper_id']==paper:items[item['key']].append(item)
            for key,label,unit,components,population,complete,metric in partitions:
                required=(*components,population,complete)
                if any(len({r['value'] for r in items[k]})!=1 for k in required):continue
                values=[items[k][0]['value'] for k in components]
                if sum(values)+items[complete][0]['value']!=items[population][0]['value']:continue
                ids=sorted({i for k in required for r in items[k] for i in r['evidence_ids']})
                row={'key':key,'label':label,'value':sum(values),'unit':unit,'paper_id':paper,
                     'quote':' '.join(self.evidence[i]['quote'] for i in ids),
                     'scope':'Disjoint policy-status subgroups; partition verified against the reported population',
                     'parent':None,'components':values,'evidence_ids':ids}
                self.measurements.append(row)
                self.observations.append({'paper_id':paper,'metric':metric,'value':row['value'],'unit':METRICS[metric]['unit'],
                    'scope':row['scope'],'basis':'Sum of explicitly disjoint policy-status categories: '+' + '.join(map(str,values)),
                    'review_status':'automatic_summary','bound':'exact','rank':15,'evidence_ids':ids,'components':values})
        novel_papers={obs['paper_id'] for obs in self.observations if obs['metric']=='zero_days_found'}
        privacy_papers={obs['paper_id'] for obs in self.observations if obs['metric']=='privacy_issues_found'}
        for paper,value,quote,locator in self.pending_privacy_subsets:
            if paper in privacy_papers:
                self.add(paper,'privacy_issues_fixed',value,quote,locator,
                         'Explicit patched case-study subset; establishes a lower bound, not the full-paper total',bound='at_least')
        for paper,quote,locator in self.pending_stages:
            if paper in novel_papers:self.parse_stages(quote,quote,locator,paper,'zero_days')
        for paper,quote,locator,rows in self.pending_tables:
            if paper not in novel_papers:continue
            for stage in STAGES:
                selected=[r['name'] for r in rows if (any(r[k]>0 for k in ('fixed','confirmed','pending')) if stage=='found'
                          else r['fixed']>0 or r['confirmed']>0 if stage=='confirmed' else r['fixed']>0)]
                self.add(paper,'vulnerability_projects_'+stage,len(set(selected)),quote,locator,
                         'Distinct affected projects in an explicit new-vulnerability status table: '+', '.join(sorted(set(selected))),rank=15)
        grouped=defaultdict(list)
        for obs in self.observations:grouped[(obs['paper_id'],obs['metric'])].append(obs)
        measured_groups={}
        for item in self.measurements:
            key=(item['paper_id'],item['key'],item['label'],item['value'],item['unit'])
            if key not in measured_groups:measured_groups[key]={**item,'evidence_ids':set(item['evidence_ids'])}
            else:measured_groups[key]['evidence_ids'].update(item['evidence_ids'])
        measured_by_paper=defaultdict(list)
        for item in measured_groups.values():
            measured_by_paper[item['paper_id']].append({**item,'evidence_ids':sorted(item['evidence_ids'])})
        papers=[]
        for paper,metadata in self.data['papers'].items():
            cells={}
            for metric in METRICS:
                observations=grouped.get((paper,metric),[])
                if not observations:continue
                rank=max(obs['rank'] for obs in observations)
                preferred=[obs for obs in observations if obs['rank']==rank]
                values=sorted({obs['value'] for obs in preferred})
                bound='at_least' if all(obs['bound']=='at_least' for obs in preferred) else 'exact'
                if bound=='exact':
                    preferred=[obs for obs in preferred if obs['bound']=='exact']
                    values=sorted({obs['value'] for obs in preferred})
                conflict=len(values)>1 and bound=='exact'
                cells[metric]={'value':None if conflict else (max(values) if bound=='at_least' else values[0]),'reported_values':values,'bound':bound,
                    'state':'conflicting' if conflict else ('source_reviewed' if rank==100 else 'automatic_summary'),
                    'evidence_ids':sorted({i for obs in preferred for i in obs['evidence_ids']}),
                    'basis':sorted({obs['basis'] for obs in preferred}),
                    'scope':sorted({obs['scope'] for obs in preferred}),
                    'other_reported_values':sorted({obs['value'] for obs in observations}-set(values)),
                    'cohort_signatures':sorted({obs['cohort_signature'] for obs in preferred if obs.get('cohort_signature')}),
                    'other_observations':observations}
            ids={key:sorted(values) for key,values in sorted(self.cve_evidence[paper].items())}
            patch_ids={key:sorted(values) for key,values in sorted(self.patch_cve_evidence[paper].items())}
            if cells or ids or patch_ids or measured_by_paper[paper]:
                titles=metadata.get('titles',[]) or [PureWindowsPath(path).name for path in metadata.get('pdfs',[])]
                papers.append({'paper_id':paper,'titles':titles,'pdfs':metadata.get('pdfs',[]),
                               'metrics':cells,'cve_ids':list(ids),'cve_evidence':ids,
                               'measurements':measured_by_paper[paper],
                               'bad_patched_cve_ids':list(patch_ids),'bad_patched_cve_evidence':patch_ids})
        totals={}
        for metric in METRICS:
            counted=[p for p in papers if p['metrics'].get(metric,{}).get('value') is not None]
            conflicts=[p['paper_id'] for p in papers if p['metrics'].get(metric,{}).get('state')=='conflicting']
            reviewed=[p for p in counted if p['metrics'][metric]['state']=='source_reviewed']
            aggregate=METRICS[metric].get('aggregate',True)
            contributions=[];seen_cohorts=set();duplicate_cohort_papers=[]
            for paper in counted:
                signatures=paper['metrics'][metric]['cohort_signatures']
                signature=signatures[0] if len(signatures)==1 else None
                if signature and signature in seen_cohorts:duplicate_cohort_papers.append(paper['paper_id']);continue
                if signature:seen_cohorts.add(signature)
                contributions.append(paper)
            totals[metric]={'reported_count_sum':sum(p['metrics'][metric]['value'] for p in contributions) if counted and aggregate else None,
                'bound':'at_least' if any(p['metrics'][metric]['bound']=='at_least' for p in counted) else 'exact',
                'source_reviewed_sum':sum(p['metrics'][metric]['value'] for p in reviewed) if reviewed and aggregate else None,
                'papers_with_counts':len(counted),'source_reviewed_papers':len(reviewed),'excluded_conflicting_papers':conflicts,
                'duplicate_cohort_papers':duplicate_cohort_papers,
                'paper_ids':[p['paper_id'] for p in counted]}
        return {'schema_version':SCHEMA_VERSION,'definition':'Explicit new/previously unknown bugs and vulnerabilities count as zero-days per user definition; generic bugs are not automatically security vulnerabilities.',
            'aggregation':'Sums of per-paper reported outcomes, not deduplicated unique lab discoveries. Different papers/projects/apps can overlap. Bad patches are a subset of zero-days, not an additional count.',
            'missing_values':'Not reported or not safely extractable, never an inferred zero. Conflicting counts are excluded from sums.',
            'metrics':METRICS,'totals':totals,'cve_ids':sorted({cve for p in papers for cve in p['cve_ids']}),
            'bad_patched_cve_ids':sorted({cve for p in papers for cve in p['bad_patched_cve_ids']}),
            'cve_count_coverage':{'assigned_count':totals['cves_assigned']['reported_count_sum'],
                                  'listed_id_count':len({cve for p in papers for cve in p['cve_ids']}),
                                  'interpretation':'Assignment counts and available ID lists are separate measures. An incomplete ID list must not reduce assignment totals.'},
            'papers':papers,'evidence':self.evidence,
            'papers_without_extractable_summary':[key for key in self.data['papers'] if key not in {p['paper_id'] for p in papers}]}


def apply_cve_annotations(builder, annotations):
    if not isinstance(annotations,list):raise ValueError('CVE annotations must be a list')
    for item in annotations:
        required=('paper_id','cve_id','category','quote','reviewer','source_url')
        if not isinstance(item,dict) or any(not isinstance(item.get(k),str) or not item[k].strip() for k in required):
            raise ValueError('CVE annotations require paper_id, cve_id, category, quote, reviewer and source_url')
        if not re.fullmatch(r'CVE-\d{4}-\d{4,}',item['cve_id']) or item['category'] not in ('assigned','bad_patched'):
            raise ValueError('Invalid CVE annotation identifier or category')
        quoted_ids={f'CVE-{m[1]}-{m[2]}' for m in CVE.finditer(item['quote'])}
        if quoted_ids!={item['cve_id']}:raise ValueError('CVE annotation quote must identify exactly the annotated CVE')
        if item['paper_id'] not in builder.data['papers']:continue
        locator={'kind':'author_confirmation','url':item['source_url'],'reviewer':item['reviewer'],
                 'provenance':item.get('provenance','Explicit author confirmation; linked CVE record is an identifier reference')}
        builder.cves(item['paper_id'],item['quote'],locator,attributable=True,bad_patched=item['category']=='bad_patched')


def build_summary(output, data):
    builder=SummaryBuilder(data)
    inventory_path=output/'pdf_inventory.json'
    if inventory_path.exists():
        inventory=json.loads(inventory_path.read_text(encoding='utf-8'))
        seen=set()
        for doc in inventory:
            cached=output/'cache/pdfs'/(doc['sha256']+'.json')
            key=(doc['sha256'],tuple(doc['paper_ids']))
            if key in seen or not cached.exists():continue
            seen.add(key)
            for page in json.loads(cached.read_text(encoding='utf-8'))['pages']:
                locator={'kind':'pdf','path':doc['path'],'sha256':doc['sha256'],'page':page['page'],
                         'section':section_name(page['text'],page['page'])}
                builder.parse(page['text'],locator,doc['paper_ids'])
    # Existing ledgers remain usable without the extraction cache. Rejected
    # evidence cannot silently reappear in a summary built from that ledger.
    for claim in data['claims']:
        if claim['review_status']=='reviewed_rejected':continue
        builder.parse(claim['quote'],claim['locator'],claim['paper_ids'])
    annotations=Path(__file__).with_name('cve_annotations.json')
    if annotations.exists():
        apply_cve_annotations(builder,json.loads(annotations.read_text(encoding='utf-8')))
    return builder.build()


def summary_html(summary, public=True):
    e=html.escape
    evidence=summary['evidence']
    missing='-' if public else 'Not reported'
    def cell(paper,metric):
        value=paper['metrics'].get(metric)
        if not value:return '<td class="missing">'+missing+'</td>'
        label=(('>= ' if value['bound']=='at_least' else '')+str(value['value'])) if value['value'] is not None else ' / '.join(map(str,value['reported_values']))+' (conflict)'
        if public:
            return '<td><b>'+e(label if value['value'] is not None else missing)+'</b></td>'
        sources=''.join('<li><a href="'+e(evidence[i]['source_url'],quote=True)+'">Source</a>: '+e(evidence[i]['quote'])+'</li>' for i in value['evidence_ids'])
        alternatives='<p>Other passages report '+e(', '.join(map(str,value['other_reported_values'])))+'; scope review may be needed.</p>' if value['other_reported_values'] else ''
        return '<td><b>'+e(label)+'</b><small>'+e(value['state'].replace('_',' '))+'</small><details><summary>Evidence</summary><ul>'+sources+'</ul><p>'+e('; '.join(value['basis']))+'</p>'+alternatives+'</details></td>'
    overview=[]
    for prefix,label in [('zero_days','Zero-days'),('zero_day_bad_patches','Zero-day bad patches (subset)'),
                         ('vulnerability_projects','Projects with vulnerabilities'),('bad_patch_projects','Projects with bad patches'),
                         ('privacy_issues','Privacy issues'),('privacy_apps','Apps with privacy findings'),
                         ('privacy_developers','Developers / Organizations with privacy findings'),
                         ('security_privacy_implications','Potential security/privacy implications'),
                         ('security_privacy_unique_implications','Unique security/privacy implications'),
                         ('security_privacy_individual_implications','Security/privacy implication occurrences'),
                         ('privacy_leak_sources','Data-leakage sources'),('exposed_api_keys','Exposed API keys'),
                         ('privacy_apis','APIs with privacy-policy deficiencies'),
                         ('known_vulnerability_occurrences','Known-library vulnerability occurrences'),
                         ('vulnerable_websites','Websites using vulnerable libraries'),('inter_app_risk_pairs','App pairs with communication risks')]:
        if prefix not in ('zero_days','zero_day_bad_patches','vulnerability_projects','bad_patch_projects','privacy_issues','privacy_apps','privacy_developers') and not any(summary['totals'][prefix+'_'+stage]['reported_count_sum'] is not None for stage in STAGES):continue
        values=[]
        for stage in STAGES:
            total=summary['totals'][prefix+'_'+stage]
            note='' if public else '<small>'+str(total['papers_with_counts'])+' papers; reviewed subtotal: '+str(total['source_reviewed_sum'] if total['source_reviewed_sum'] is not None else 'not reported')+'</small>'
            values.append('<td><b>'+('>= ' if total['bound']=='at_least' else '')+str(total['reported_count_sum'] if total['reported_count_sum'] is not None else missing)+'</b>'+note+'</td>')
        overview.append('<tr><th scope="row">'+label+'</th>'+''.join(values)+'</tr>')
    cves=summary['totals']['cves_assigned']
    overview_html='<table class="summary-overview"><thead><tr><th>'+('Research outcomes' if public else 'Reported-count sums')+'</th><th>Found</th><th>Confirmed</th><th>Fixed</th></tr></thead><tbody>'+''.join(overview)+'</tbody></table>'
    cve_value=('>= ' if cves['bound']=='at_least' else '')+str(cves['reported_count_sum'] if cves['reported_count_sum'] is not None else 'Not reported')
    if not public:
        overview_html+='<p><b>Reported CVE assignments: '+e(cve_value)+'</b> &middot; '+str(len(summary['cve_ids']))+' distinct IDs linked to discovery evidence.</p>'
    for field,label in [('cve_ids','Assigned CVE IDs'),('bad_patched_cve_ids','Existing CVEs with bad patches (not new assignments)')]:
        if public:
            label='Published CVE identifiers' if field=='cve_ids' else 'CVEs with bad patches'
            ids=', '.join('<a href="https://www.cve.org/CVERecord?id='+e(cve,quote=True)+'">'+e(cve)+'</a>' for cve in summary[field])
            overview_html+='<details open><summary>'+label+' ('+str(len(summary[field]))+')</summary><p>'+ (ids or missing)+'</p></details>'
        else:
            overview_html+='<details><summary>'+label+' ('+str(len(summary[field]))+')</summary><p>'+e(', '.join(summary[field]) or 'Not reported')+'</p></details>'
    sections=[]
    groups=[('Vulnerability Discovery','vulnerability',[
        ('zero_days','Zero-days'),('vulnerability_projects','Affected projects'),('zero_day_bad_patches','Bad patches'),('bad_patch_projects','Bad-patch projects')]),
        ('Privacy Discovery','privacy', [('privacy_issues','Privacy issues'),('privacy_apps','Apps'),('privacy_developers','Developers / Organizations')])]
    for title,category,groupset in groups:
        keys=[prefix+'_'+stage for prefix,_ in groupset for stage in STAGES]
        if category=='vulnerability':keys+=['cves_assigned']
        else:keys+=['privacy_apps_disclosed','privacy_developers_disclosed']
        headers='<th>Paper</th>'+''.join('<th>'+e(METRICS[k]['label'])+'</th>' for k in keys)
        if category=='vulnerability':headers+=('<th>Published CVE IDs</th><th>CVEs with bad patches</th>' if public else '<th>Assigned CVE IDs linked to discovery evidence</th><th>Bad-patched existing CVE IDs (not new assignments)</th>')
        rows=[]
        for paper in summary['papers']:
            if not any(k in paper['metrics'] for k in keys) and not (category=='vulnerability' and paper['cve_ids']):continue
            if public and not any(paper['metrics'].get(k,{}).get('value') is not None for k in keys) and not paper['cve_ids']:continue
            label=' / '.join(paper['titles']) or paper['paper_id']
            if public:label=label.replace('{','').replace('}','').replace('\\&','&')
            identifier='' if public else '<small>'+e(paper['paper_id'])+'</small>'
            row='<tr><th scope="row">'+e(label)+identifier+'</th>'+''.join(cell(paper,k) for k in keys)
            if category=='vulnerability':
                ids=[]
                for cve in paper['cve_ids']:
                    refs=paper['cve_evidence'][cve]
                    link='https://www.cve.org/CVERecord?id='+cve if public else evidence[refs[0]]['source_url']
                    ids.append('<a href="'+e(link,quote=True)+'">'+e(cve)+'</a>')
                row+='<td>'+('<br>'.join(ids) or '<span class="missing">'+(missing if public else 'IDs not reported / not attributable')+'</span>')+'</td>'
                patch_ids=['<a href="'+e('https://www.cve.org/CVERecord?id='+cve if public else evidence[paper['bad_patched_cve_evidence'][cve][0]]['source_url'],quote=True)+'">'+e(cve)+'</a>' for cve in paper['bad_patched_cve_ids']]
                row+='<td>'+('<br>'.join(patch_ids) or '<span class="missing">'+missing+'</span>')+'</td>'
            rows.append(row+'</tr>')
        footer='<tr><th>'+('Reported total' if public else 'Reported-count sum<small>May overlap across papers</small>')+'</th>'+''.join('<td><b>'+('>= ' if summary['totals'][k]['bound']=='at_least' else '')+str(summary['totals'][k]['reported_count_sum'] if summary['totals'][k]['reported_count_sum'] is not None else missing)+'</b>'+('' if public else '<small>'+str(summary['totals'][k]['papers_with_counts'])+' papers</small>')+'</td>' for k in keys)
        if category=='vulnerability':
            footer+=('<td colspan="2"></td>' if public else '<td>'+str(len(summary['cve_ids']))+' distinct evidence-linked IDs<small>Not the reported CVE-count sum</small></td><td>'+str(len(summary['bad_patched_cve_ids']))+' distinct bad-patched existing CVEs</td>')
        sections.append('<section class="discovery-summary"><h2>'+title+'</h2><div class="summary-scroll"><table><thead><tr>'+headers+'</tr></thead><tbody>'+''.join(rows)+'</tbody><tfoot>'+footer+'</tr></tfoot></table></div></section>')
    measurement_groups=[]
    for paper in summary['papers']:
        label=(' / '.join(paper['titles']) or paper['paper_id']).replace('{','').replace('}','')
        measurements=paper.get('measurements',[])
        measurement_rows=[]
        for index,item in enumerate(measurements):
            value=format(item['value'],'g') if isinstance(item['value'],float) else str(item['value'])
            detail=''
            if not public:
                detail='<details><summary>Evidence</summary>'+''.join('<p><a href="'+e(evidence[i]['source_url'],quote=True)+'">Source</a>: '+e(evidence[i]['quote'])+'</p>' for i in item['evidence_ids'])+'</details>'
            paper_cell='<th class="measurement-paper" scope="rowgroup" rowspan="'+str(len(measurements))+'">'+e(label)+'</th>' if index==0 else ''
            measurement_rows.append('<tr>'+paper_cell+'<td class="measurement-label">'+e(item['label'])+detail+'</td><td class="measurement-value"><b>'+e(value)+'</b></td><td class="measurement-unit">'+e(item['unit'])+'</td></tr>')
        if measurement_rows:
            measurement_groups.append('<tbody>'+''.join(measurement_rows)+'</tbody>')
    if measurement_groups:
        sections.append('<section id="measured-findings"><h2>Other Security and Privacy Findings</h2><div class="measurement-scroll"><table><thead><tr><th>Paper</th><th>Finding / Measurement</th><th>Reported value</th><th>Unit</th></tr></thead>'+''.join(measurement_groups)+'</table></div></section>')
    introduction='' if public else '<p>'+e(summary['definition'])+'</p><p>'+e(summary['aggregation'])+'</p><p>'+e(summary['missing_values'])+'</p><p><a href="summary_statistics.csv">Summary CSV</a> &middot; <a href="summary_statistics.json">Summary JSON and evidence</a> &middot; <a href="summary_evidence.csv">Summary evidence CSV</a></p>'
    return '<div id="discovery-statistics"><h2>'+('Discovery Highlights' if public else 'Discovery Summary Statistics')+'</h2>'+introduction+overview_html+''.join(sections)+'</div>'


def jekyll_report_html(summary):
    return ('---\nlayout: archive\ntitle: "Discoveries"\nhide_title: true\npermalink: /report/\nauthor_profile: true\n---\n'
            +'<style>'+PUBLIC_REPORT_STYLES+'</style>\n'+_public_report_content(summary))


PUBLIC_REPORT_STYLES='''
.research-impact{min-width:0;max-width:100%;font-size:14px;color:#202b30;line-height:1.5}
.research-impact h2{font-size:20px;margin:28px 0 14px}
.research-impact a{color:#126b83}.research-impact table{display:table;width:100%;border-collapse:collapse;table-layout:fixed;border:0;margin:0 0 1em}
.research-impact th,.research-impact td{border:0;border-bottom:1px solid #d5dfe0;padding:12px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
.research-impact thead,.research-impact tfoot{background:#edf3f1}.research-impact tbody th{font-weight:600;background:#f5f8f7}
.research-impact .summary-overview th:first-child{width:30%}.research-impact .summary-overview td b{font-size:16px}
.research-impact .summary-scroll{max-width:100%;overflow-x:auto;margin:0 0 30px;border-top:1px solid #d5dfe0}
.research-impact .summary-scroll table{min-width:2400px}.research-impact .summary-scroll th:first-child{width:280px}
.research-impact .summary-scroll th,.research-impact .summary-scroll td{font-size:13px}.research-impact .missing{color:#65767c}
.research-impact .measurement-scroll{max-width:100%;overflow-x:auto}.research-impact .measurement-scroll table{min-width:650px}.research-impact .measurement-scroll th:first-child{width:32%}.research-impact .measurement-scroll th:nth-child(2){width:40%}
.research-impact details{margin:12px 0;color:#3f5962}.research-impact summary{cursor:pointer}.research-impact details p{overflow-wrap:anywhere}
@media(max-width:600px){.research-impact h2{font-size:19px}
.research-impact th,.research-impact td{padding:8px;font-size:12px}.research-impact .summary-overview td b{font-size:14px}
.research-impact .measurement-scroll table{min-width:0}.research-impact .measurement-scroll thead{display:none}
.research-impact .measurement-scroll tbody tr{display:grid;grid-template-columns:minmax(0,1fr) max-content;column-gap:12px;padding:10px 0;border-bottom:1px solid #d5dfe0}
.research-impact .measurement-scroll th,.research-impact .measurement-scroll td{border:0;padding:4px 0;background:none}
.research-impact .measurement-scroll th.measurement-paper{grid-column:1/-1;width:auto;font-weight:600}
.research-impact .measurement-scroll .measurement-label{grid-column:1;grid-row:1}
.research-impact .measurement-scroll .measurement-value{grid-column:2;grid-row:1;text-align:right;font-size:16px}
.research-impact .measurement-scroll .measurement-unit{grid-column:2;grid-row:2;text-align:right;color:#65767c}
.research-impact .measurement-scroll tbody tr:first-child .measurement-label,.research-impact .measurement-scroll tbody tr:first-child .measurement-value{grid-row:2}
.research-impact .measurement-scroll tbody tr:first-child .measurement-unit{grid-row:3}}
'''


def _public_report_content(summary):
    return '<div class="research-impact">'+summary_html(summary,public=True)+'</div>'


def public_report_html(summary):
    return ('''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Discoveries</title>
<style>body{font:14px system-ui;margin:24px auto;padding:0 24px;max-width:1440px}
@media(max-width:600px){body{padding:0 12px;margin:16px auto}}
'''+PUBLIC_REPORT_STYLES+'</style></head><body><main>'+_public_report_content(summary)+'</main></body></html>')
