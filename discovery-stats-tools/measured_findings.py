"""Extract measured security/privacy outcomes, keeping units and subgroups distinct."""
import re
import hashlib

from evidence import NUM, count_value, normalize

COMBINED = r'(?:security\s*(?:/|and|or|&)\s*privacy|privacy\s*(?:/|and|or|&)\s*security)'
IMPLICATION = COMBINED + r'\s+(?:implications?|concerns?|risks?|issues?)'
PERCENT = r'(?:\s*\(\s*\d+(?:\.\d+)?\s*%\s*\))?'
PRIOR = re.compile(r'prior\s+work|previous\s+(?:studies|research|work)|related\s+work|according\s+to',re.I)

RULES = [
    ('security_privacy_implications_found','Potential security/privacy implications','implications',
     r'(?P<n>'+NUM+r')(?:\s*\(\s*(?P<rate>\d+(?:\.\d+)?)\s*%\s*\))?\s+(?:exhibited?|have|had|showed?|presented?|involved?)\s+(?:potential\s+)?'+IMPLICATION),
    ('security_privacy_unique_implications_found','Unique security/privacy implications','unique implications',
     r'(?P<n>'+NUM+r')\s+unique\s+(?:SPIs|'+IMPLICATION+r')\b'),
    ('security_privacy_individual_implications_found','Security/privacy implication occurrences','occurrences',
     r'(?P<n>'+NUM+r')\s+individual\s+(?:SPIs|'+IMPLICATION+r')\b'),
    ('measurement_functionality_differences','Functionality differences examined','differences',
     r'\bAmong\s+(?:the\s+)?(?P<n>'+NUM+r')\s+functionality\s+differences\s+identified\b'),
    ('measurement_implication_categories','Security/privacy concern categories','categories',
     r'(?P<n>'+NUM+r')\s+distinct\s+categories\s+of\s+(?:'+COMBINED+r'\s+(?:concerns|implications)|SPIs)\b'),
    ('privacy_leak_sources_found','Data-leakage sources','sources',
     r'(?P<n>'+NUM+r')\s+sources\s+of\s+(?:sensitive\s+)?data\s+leakage\b'),
    ('exposed_api_keys_found','Exposed API keys','keys',
     r'(?P<n>'+NUM+r')\s+(?:leaked|exposed)\s+(?:API\s+)?keys\s+(?:in\s+the\s+wild|(?:on|in)\s+GitHub|in\s+Android)'),
    ('known_vulnerability_occurrences_found','Known-library vulnerability occurrences detected','occurrences',
     r'(?:detects|identifies|detected|identified)\s+(?P<n>'+NUM+r')\s+vulnerabilities\s+(?:on|across)\s+'+NUM+r'\s+(?:top-traffic\s+)?websites\b'),
    ('vulnerable_websites_found','Websites using vulnerable outdated libraries','websites',
     r'(?P<n>'+NUM+r')\s+sites\)?\s+had\s+at\s+least\s+one\s+vulnerability\s+due\s+to\s+using\s+(?:identified\s+)?outdated\s+libraries\b'),
    ('inter_app_risk_pairs_found','App pairs classified as high/medium communication risk','app pairs',
     r'(?P<n>'+NUM+r')\s+app\s+pairs\s+(?:are\s+)?classified\s+as\s+high/medium\s+risk\b'),
    ('privacy_risk_apps','Apps with assessed security/privacy risks','apps',
     r'(?P<n>'+NUM+r')\s+apps'+PERCENT+r'\s+are\s+assessed\s+to\s+have\s+at\s+least\s+one\s+type\s+of\s+risks\b'),
    ('privacy_gdpr_skills','Data-collecting skills with GDPR non-compliance','skills',
     r'(?P<n>'+NUM+r')\s+skills\s+collecting\s+data\s+have\s+GDPR\s+non-compliance\s+issues\b'),
    ('privacy_incomplete_policy_skills','Skills with incomplete privacy policies','skills',
     r'(?P<n>'+NUM+r')\s+skills\s+failing\s+to\s+provide\s+a\s+complete\s+privacy\s+policy\b'),
    ('privacy_incomplete_policy_apis','APIs with incomplete privacy policies','APIs',
     r'(?P<n>'+NUM+r')\s+APIs\s+have\s+an?\s+incomplete\s+privacy\s+policy\b'),
    ('privacy_api_password_requests','APIs requesting passwords','APIs',
     r'(?P<n>'+NUM+r')\s+APIs\s+ask\s+for\s+passwords\s+through\s+parameters\b'),
    ('privacy_api_key_requests','APIs requesting consumer keys','APIs',
     r'(?P<n>'+NUM+r')\s+APIs\s+asking\s+for\s+different\s+types\s+of\s+keys\b'),
    ('privacy_api_no_website','Data-collecting APIs without product websites','APIs',
     r'(?P<n>'+NUM+r')\s+APIs\s+don.t\s+provide\s+(?:the\s+)?product\s+websites\b'),
    ('privacy_api_no_policy_link','Data-collecting APIs without privacy-policy links','APIs',
     r'(?P<n>'+NUM+r')\s+APIs\s+provide\s+a\s+website\s+without\s+a\s+privacy\s+policy\s+link\b'),
    ('privacy_api_broken_policy_link','Data-collecting APIs with broken privacy-policy links','APIs',
     r'(?P<n>'+NUM+r')\s+APIs\s+provide\s+a\s+broken\s+privacy\s+policy\s+link\b'),
    ('privacy_api_complete_policy','Data-collecting APIs with complete policies (context)','APIs',
     r'only\s+(?P<n>'+NUM+r')\s+out\s+of\s+'+NUM+r'\s+APIs'+PERCENT+r'\s+collect\s+data\s+and\s+provide\s+a\s+complete\s+privacy\s+policy\b'),
    ('privacy_apps_missing_policy','Apps lacking privacy policies','apps',
     r'(?P<n>'+NUM+r')\s+apps\s+lack\s+a\s+privacy\s+policy\b'),
    ('privacy_apps_incomplete_policy','Apps with incomplete privacy policies','apps',
     r'(?P<n>'+NUM+r')\s+apps\s+have\s+an?\s+incomplete\s+privacy\s+policy\b'),
    ('privacy_apps_complete_policy','Data-collecting apps with complete policies (context)','apps',
     r'only\s+(?P<n>'+NUM+r')\s+apps'+PERCENT+r'\s+have\s+a\s+complete\s+privacy\s+policy\b'),
    ('privacy_data_collecting_apps_examined','Apps calling data-collecting APIs (context)','apps',
     r'(?P<n>'+NUM+r')\s+apps\s+calling\s+'+NUM+r'\s+APIs\s+that\s+contain\s+data\s+collection\s+behaviors\b'),
]
COMPILED = [(key,label,unit,re.compile(pattern,re.I)) for key,label,unit,pattern in RULES]


def measured_findings(text, privacy_context=False):
    """Return source-backed observations; no developer confirmation is required."""
    clean=normalize(text)
    clean=re.sub(r'[\u201c\u201d]','"',clean)
    context=privacy_context or bool(re.search(IMPLICATION+r'|privacy|data\s+leakage|leaked\s+keys|outdated\s+librar|communication\s+risk|high/medium\s+risk',clean,re.I))
    if not context:return []
    results=[]

    def add(key,label,value,unit,start,end,scope='',parent=None):
        left=max(clean.rfind('. ',0,start),clean.rfind('\u2022',0,start))+1
        stop=clean.find('. ',end)
        right=min(len(clean),end+450) if stop<0 else stop+1
        quote=clean[max(left,start-250):right].strip()
        if PRIOR.search(quote):return
        if re.search(r'(?i)(?:would|could|might|hypothetical|synthetic)\s+(?:find|identify|contain|have)',quote):return
        row={'key':key,'label':label,'value':value,'unit':unit,'quote':quote,'scope':scope or label,'parent':parent}
        if key.startswith('exposed_api_keys_') and key!='exposed_api_keys_found' and re.search(r'used to access Paid APIs',quote,re.I):
            row['key']+=':paid';row['label']+=' used for paid APIs';row['scope']=row['label']
        if key in ('security_privacy_unique_implications_found','security_privacy_individual_implications_found') and len(re.findall(r'\b\d[\d,]*\b',quote))>=3:
            canonical=re.sub(IMPLICATION,r'SPIs',quote,flags=re.I).lower()
            row['cohort_signature']=hashlib.sha256(normalize(canonical).encode()).hexdigest()
        results.append(row)

    for key,label,unit,pattern in COMPILED:
        for match in pattern.finditer(clean):
            if key.startswith('measurement_') and not re.search(IMPLICATION+r'|\bSPIs\b',clean,re.I):continue
            actual_key,actual_label,parent=key,label,None
            if key=='exposed_api_keys_found' and not re.search(r'in\s+the\s+wild$',match.group(),re.I):
                platform='Android' if re.search('Android$',match.group(),re.I) else 'GitHub'
                actual_key='exposed_api_keys_'+platform.lower();actual_label=label+' in '+platform+' code';parent=key
            add(actual_key,actual_label,count_value(match['n']),unit,match.start(),match.end(),parent=parent)
            if key=='security_privacy_implications_found' and match.groupdict().get('rate'):
                add('security_privacy_implication_rate','Functionality differences with potential security/privacy implications',
                    float(match['rate']),'%',match.start(),match.end(),'Reported proportion of examined functionality differences',key)

    # Category labels, not feature categories: S1/S2/... belong to the explicit
    # security/privacy implication taxonomy. Their counts are never added to its total.
    category=re.compile(r'(?P<label>[A-Z][A-Za-z &/,-]{2,70})"?\s*\(\s*(?P<code>S\d+)\s*\)'
                        r'(?:(?!\(S\d+\)).){0,150}?\bwith\s+(?P<n>'+NUM+r')\s+(?:instances|cases)\b',re.I)
    for match in category.finditer(clean):
        label=match['label'].strip(' ,"')
        add('implication_category:'+match['code'].upper(),label+' ('+match['code'].upper()+')',
            count_value(match['n']),'instances',match.start(),match.end(),
            'Category of measured potential security/privacy implications','security_privacy_implications_found')

    leak_detail=re.compile(r'(?P<n>'+NUM+r')\s+(?:(?:of\s+these\s+)?sources\s+)?leaked\s+(?P<type>network|database|location|user\s+account)\s+(?:sensitive\s+)?data\b',re.I)
    if re.search(r'sources\s+of\s+data\s+leakage',clean,re.I):
        for match in leak_detail.finditer(clean):
            kind=match['type'].lower()
            add('leak_source_category:'+kind,kind.capitalize()+' data-leakage sources',count_value(match['n']),
                'sources',match.start(),match.end(),'Type of measured data-leakage source','privacy_leak_sources_found')

    rate=re.compile(r'(?P<n>\d+(?:\.\d+)?)%\s+of\s+(?:the\s+)?privacy\s+policies\s+(?:fail\s+to\s+comply\s+with|(?:do\s+not|don.t)\s+comply\s+with)\s+GDPR',re.I)
    for match in rate.finditer(clean):
        add('privacy_policy_noncompliance_rate','Privacy policies failing GDPR compliance',float(match['n']),'%',
            match.start(),match.end(),'Reported percentage; no absolute count inferred')
    api_rate=re.compile(r'(?P<n>'+NUM+r')\s+APIs\s+(?:that\s+)?collect\s+sensitive\s+data\s+and\s+(?P<rate>\d+(?:\.\d+)?)%\s+of\s+them\s+don.t\s+provide\s+a\s+complete\s+privacy\s+policy',re.I)
    for match in api_rate.finditer(clean):
        add('privacy_sensitive_apis_examined','Sensitive-data-collecting APIs examined',count_value(match['n']),'APIs',match.start(),match.end(),'Study population, not a count of policy violations')
        add('privacy_incomplete_api_policy_rate','Sensitive-data APIs without complete privacy policies',float(match['rate']),'%',match.start(),match.end(),'Reported percentage; no absolute count inferred')
    return results
