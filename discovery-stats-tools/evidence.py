"""Conservative, reviewable discovery-claim extraction. No inferred lab totals."""
import hashlib
import re

VERSION = 1
CVE = re.compile(r'\bCVE[-\u2010-\u2014\s]+(\d{4})[-\u2010-\u2014\s]+(\d{4,})\b',re.I)
TOPIC = re.compile(r'zero[ -]?day|0[ -]?day|vulnerabilit|\bCVEs?\b|faulty.{0,20}patch|bad.{0,15}patch|'
                   r'privacy|data leak|policy.viola|non.complian|security (?:bug|issue|flaw)|'
                   r'responsible disclos|high.severity (?:issue|finding)',re.I)
ACTION = re.compile(r'discover|\bfind\b|\bfound\b|detect|uncover|identify|identified|confirm|acknowledg|'
                    r'fixed|patched|repair|disclos|report|assign|award|affected|viola|leak|expos',re.I)
BACKGROUND = re.compile(r'prior work|previous (?:work|study|studies)|related work|for example|e\.g\.|'
                         r'existing (?:benchmark|dataset)|synthetic|injected|artificial|training (?:set|data)',re.I)
WORDS = {'zero':0,'one':1,'two':2,'three':3,'four':4,'five':5,'six':6,'seven':7,'eight':8,
         'nine':9,'ten':10,'eleven':11,'twelve':12,'thirteen':13,'fourteen':14,'fifteen':15,
         'sixteen':16,'seventeen':17,'eighteen':18,'nineteen':19,'twenty':20,'thirty':30,
         'forty':40,'fifty':50,'sixty':60,'seventy':70,'eighty':80,'ninety':90,'hundred':100,'thousand':1000,'million':1000000}
WORD_NUMBER=r'(?:'+'|'.join(WORDS)+r')(?:[ -]+(?:'+'|'.join(WORDS)+r'|and)){0,7}'
NUM = r'(?<![\w.,\-])(?:\d{1,3}(?:,\d{3})+|\d+|'+WORD_NUMBER+r')(?![\w.,])'
ENTITY = (r'(?:zero[ -]?day|0[ -]?day)\s+(?:(?:bad|faulty|security)\s+)*patch(?:es)?|'
          r'(?:zero[ -]?day|0[ -]?day)(?:\s+(?:security|software|new|previously unknown))*\s+(?:vulnerabilit(?:y|ies)|bugs?|flaws?)|'
          r'zero[ -]?days?|0[ -]?days?|'
          r'vulnerabilit(?:y|ies)|CVEs?|(?:faulty|bad|incorrect|incomplete)\s+(?:security\s+)?patch(?:es)?|'
          r'privacy\s+(?:issues?|violations?|leaks?|risks?|problems?)|(?:policy|GDPR)\s+violations?|'
          r'(?:security\s+)?bugs?|projects?|repositories|applications?|apps?|developers?|vendors?')
COUNT_ENTITY = re.compile(r'(?P<n>'+NUM+r')\s+(?P<mod>(?:(?!and\b|or\b|of\b|in\b|by\b|from\b|to\b|for\b|with\b|across\b)[A-Za-z-]+\s+){0,4}?)(?P<entity>'+ENTITY+r')\b',re.I)
STATUS = re.compile(r'(?P<fixed>fixed|patched|repaired|resolved)|(?P<confirmed>confirmed|acknowledged|validated)|'
                    r'(?P<found>discovered|found|detected|identified|uncovered|revealed)|(?P<assigned>assigned|awarded|obtained)',re.I)


def normalize(text):
    text=text.replace('\u00ad','').replace('\ufb01','fi').replace('\ufb02','fl')
    text=re.sub(r'(?<=\w)-\s*\n\s*(?=[a-z])','',text)
    text=re.sub(r'[\u2010-\u2014]','-',text)
    return re.sub(r'\s+',' ',text).strip()


def count_value(text):
    if text[0].isdigit():return int(text.replace(',',''))
    total=current=0
    for word in re.split('[ -]+',text.lower()):
        if word=='and':continue
        value=WORDS[word]
        if value==100:current=max(1,current)*value
        elif value>=1000:total+=max(1,current)*value;current=0
        else:current+=value
    return total+current


def metric_for(entity, status):
    entity=entity.lower()
    if 'patch' in entity:
        base='zero_day_bad_patches' if re.search(r'zero|0.day',entity) else 'bad_patches'
    elif re.search(r'zero|0.day',entity): base='zero_days'
    elif 'cve' in entity: return 'cves_assigned' if status=='assigned' else 'cves_reported'
    elif 'privacy' in entity or 'violation' in entity: base='privacy_issues'
    elif 'project' in entity or 'repositories' in entity: return 'projects_involved'
    elif re.search(r'app|application',entity): return 'apps_involved'
    elif 'developer' in entity: return 'developers_involved'
    elif 'vendor' in entity: return 'vendors_involved'
    elif 'bug' in entity and 'security' not in entity: base='bugs'
    else: base='vulnerabilities'
    return base+'_'+(status or 'reported')


def extract_claims(text, locator, paper_ids):
    """Every item remains needs_review; author attribution and overlap need judgment."""
    cleaned=normalize(text)
    # Retain contiguous sentences rather than matching numbers across unrelated paragraphs.
    sentences=list(re.finditer(r'.+?(?:[.!?](?=\s+[A-Z\[(])|$)',cleaned))
    claims=[]
    for index,sentence in enumerate(sentences):
        quote=sentence.group().strip()
        if not TOPIC.search(quote):
            if index and ACTION.search(quote) and re.search(NUM,quote,re.I) and TOPIC.search(sentences[index-1].group()):
                quote=sentences[index-1].group().strip()+' '+quote
            else:continue
        ids=sorted({f'CVE-{m[1]}-{m[2]}' for m in CVE.finditer(quote)})
        if not ids and not ACTION.search(quote):
            continue
        if len(quote)>2200:
            # Large layout/table blocks remain evidence candidates, not trusted scalar totals.
            pieces=[quote[max(0,m.start()-350):min(len(quote),m.end()+650)] for m in TOPIC.finditer(quote)]
        else:
            pieces=[quote]
        for excerpt in dict.fromkeys(pieces):
            metrics=[]
            for match in COUNT_ENTITY.finditer(excerpt):
                entity=match['entity']
                before=excerpt[max(0,match.start()-160):match.start()]
                modifier=match['mod']
                status_matches=list(STATUS.finditer(before+' '+modifier))
                status=status_matches[-1].lastgroup if status_matches else None
                if not status:
                    after=excerpt[match.end():match.end()+65]
                    trailing=re.match(r'\s*(?:(?:have|has|had|were|was|are|is|been|all|already|also|now)\s+)*(confirmed|acknowledged|fixed|patched|assigned)\b',after,re.I)
                    if trailing:
                        word=trailing[1].lower()
                        status='fixed' if word in ('fixed','patched') else 'assigned' if word=='assigned' else 'confirmed'
                metrics.append({'metric':metric_for(entity,status),'value':count_value(match['n']),
                                'number_text':match['n'],'entity_text':entity,
                                'status_in_text':status,'kind':'explicit_number_near_entity'})
            cves=sorted({f'CVE-{m[1]}-{m[2]}' for m in CVE.finditer(excerpt)})
            flags=['Automatic extraction; verify subject, scope and overlap before accepting any count.']
            if BACKGROUND.search(excerpt): flags.append('May describe prior work, a benchmark, or synthetic findings.')
            if not re.search(r'\bwe\b|\bour\b',excerpt,re.I): flags.append('Author attribution is not established by this excerpt.')
            if cves: flags.append('CVE mentions do not establish discovery, assignment or unique new vulnerabilities.')
            if re.search(r'\d[\d,]*\s*%',excerpt): flags.append('Contains percentages; do not treat them as counts.')
            if re.search(r'evaluat|analyz|benchmark|dataset|corpus|studied|sample',excerpt,re.I):
                flags.append('Study population/benchmark counts are not automatically affected-project or new-discovery counts.')
            ident=hashlib.sha256((str(locator)+'|'+excerpt).encode()).hexdigest()[:24]
            claims.append({'id':ident,'paper_ids':paper_ids,'locator':locator,'quote':excerpt,
                           'metrics':metrics,'cve_mentions':cves,'review_status':'needs_review',
                           'flags':flags})
    # Measured outcomes need not contain a discovery/confirmation verb. Retain
    # them from artifact prose too, without upgrading them to vulnerabilities.
    from measured_findings import measured_findings
    by_quote={claim['quote']:claim for claim in claims}
    for measured in measured_findings(text):
        quote=measured['quote']
        if quote in by_quote:
            by_quote[quote].setdefault('measured_candidates',[]).append(measured)
            continue
        ident=hashlib.sha256((str(locator)+'|'+quote).encode()).hexdigest()[:24]
        claim={'id':ident,'paper_ids':paper_ids,'locator':locator,'quote':quote,
            'metrics':[],'cve_mentions':[],'review_status':'needs_review','measured_candidates':[measured],
            'flags':['Measured outcome; verify attribution, units, population and scope. Developer confirmation is a separate status.']}
        claims.append(claim);by_quote[quote]=claim
    return claims


def merge_claims(claims):
    merged={}
    for claim in claims:
        key=(tuple(sorted(claim['paper_ids'])),normalize(claim['quote']))
        if key in merged:
            old=merged[key]
            if claim['locator'] not in old['other_locations']:
                old['other_locations'].append(claim['locator'])
        else:
            merged[key]={**claim,'other_locations':[]}
    return list(merged.values())
