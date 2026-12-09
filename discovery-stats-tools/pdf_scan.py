import hashlib
import logging
from pathlib import Path
import re
from urllib.parse import urlsplit, unquote

from pypdf import PdfReader

logging.getLogger('pypdf').setLevel(logging.ERROR)


def file_digest(path):
    digest=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''): digest.update(block)
    return digest.hexdigest()


def extract_pdf(path):
    reader=PdfReader(str(path),strict=False)
    if reader.is_encrypted:
        if not reader.decrypt(''): raise ValueError('Encrypted PDF requires a password')
    pages=[]
    for index,page in enumerate(reader.pages,1):
        errors=[]
        try: text=page.extract_text() or ''
        except Exception as exc: text='';errors.append(f'Text extraction: {type(exc).__name__}: {exc}')
        if re.search(r'[\ud800-\udfff]',text):
            text=re.sub(r'[\ud800-\udfff]','\ufffd',text)
            errors.append('Invalid Unicode glyph mapping replaced with U+FFFD; visual review required')
        links=[]
        for ref in page.get('/Annots',[]):
            try:
                action=ref.get_object().get('/A',{})
                uri=action.get('/URI')
                if uri: links.append(re.sub(r'[\ud800-\udfff]','\ufffd',str(uri)))
            except Exception as exc: errors.append(f'Link extraction: {exc}')
        links.extend(re.findall(r'https?://[^\s<>\[\]{}]+',text))
        pages.append({'page':index,'text':text,'urls':list(dict.fromkeys(u.rstrip('.,;:)') for u in links)),
                      'errors':errors,'requires_ocr_or_visual_review':len(text.strip())<80,
                      'reference_heading':bool(re.search(r'(?im)^\s*(?:\d+\.?\s+)?references\s*$',text))})
    return {'pages':pages,'metadata_title':re.sub(r'[\ud800-\udfff]','\ufffd',str((reader.metadata or {}).get('/Title',''))),
            'page_count':len(pages)}


def variant_name(name):
    return re.sub(r'-(?:local|long|final)(?=\.pdf$)','',name,flags=re.I).lower()


def match_entries(path, entries):
    name=Path(path).name.lower()
    exact=[];variants=[]
    for entry in entries:
        url=entry.get('url_pdf','')
        filename=unquote(urlsplit(url).path.rsplit('/',1)[-1]).lower()
        if filename and filename==name: exact.append(entry)
        elif filename and variant_name(filename)==variant_name(name): variants.append(entry)
    return exact or variants, 'exact_pdf_filename' if exact else 'filename_variant' if variants else 'unmatched'
