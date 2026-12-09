"""Small persistent-state helpers shared by the collection and update stages."""
import hashlib
import json
import os
from pathlib import Path
import tempfile

VERSION = 1


def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False).encode('utf-8')).hexdigest()


def file_hash(path):
    path = Path(path)
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def write_if_changed(path, content):
    path = Path(path)
    raw = content.encode('utf-8') if isinstance(content,str) else content
    if path.is_file() and path.read_bytes() == raw:
        return False
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,temporary = tempfile.mkstemp(dir=path.parent,suffix='.tmp')
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(raw)
        os.replace(temporary,path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return True


def json_text(value):
    return json.dumps(value,indent=2,ensure_ascii=False)


def refresh_reason(previous, now, refresh_seconds, changed_only=False, force=False, github_mode='public-api'):
    if force:
        return 'forced'
    if previous is None:
        return 'new'
    meta = previous.get('_source_meta',{})
    if meta.get('version') != VERSION:
        return 'untracked'
    if github_mode == 'public-api' and meta.get('mode') == 'skip':
        return 'enabled'
    if meta.get('retry_after',0) > now:
        return None
    if meta.get('retry_after',0):
        return 'retry'
    if not meta.get('last_success') and meta.get('mode') != 'skip':
        return 'retry'
    if not changed_only and now-meta.get('last_attempt',0) >= refresh_seconds:
        return 'expired'
    return None
