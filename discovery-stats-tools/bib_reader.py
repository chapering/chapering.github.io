"""Read BibTeX fields without discarding nested braces, quotes or comments."""
import re


def read_entries(text):
    # Comments retain newlines so diagnostics still refer to the input text.
    text=re.sub(r'(?m)(?<!\\)%[^\n]*','',text)
    entries=[]
    cursor=0
    while True:
        match=re.search(r'@(\w+)\s*([{(])',text[cursor:])
        if not match: break
        kind=match[1].lower()
        i=cursor+match.end()
        close='}' if match[2]=='{' else ')'
        if kind in ('comment','preamble','string'):
            depth=1
            while i<len(text) and depth:
                if text[i]=='\\': i+=2; continue
                if text[i]==match[2]: depth+=1
                elif text[i]==close: depth-=1
                i+=1
            cursor=i
            continue
        comma=text.find(',',i)
        if comma<0: raise ValueError('Missing BibTeX entry key separator')
        key=text[i:comma].strip();i=comma+1;fields={}
        while i<len(text):
            while i<len(text) and (text[i].isspace() or text[i]==','): i+=1
            if i>=len(text): raise ValueError(f'Unclosed entry {key}')
            if text[i]==close: i+=1;break
            field=re.match(r'([\w-]+)\s*=\s*',text[i:])
            if not field: raise ValueError(f'Invalid field in {key} near {text[i:i+40]!r}')
            name=field[1].lower();i+=field.end();parts=[]
            while True:
                while text[i].isspace(): i+=1
                if text[i] in '{"':
                    opening=text[i];ending='}' if opening=='{' else '"';i+=1;start=i;depth=1 if opening=='{' else 0
                    while i<len(text):
                        if text[i]=='\\': i+=2;continue
                        if opening=='{' and text[i]=='{': depth+=1
                        elif text[i]=='}':
                            depth-=1
                            if opening=='{' and depth==0: break
                        elif opening=='"' and text[i]=='"' and depth==0: break
                        elif opening=='"' and text[i]=='{': depth+=1
                        i+=1
                    if i>=len(text): raise ValueError(f'Unclosed field {key}.{name}')
                    parts.append(text[start:i]);i+=1
                else:
                    start=i
                    while i<len(text) and text[i] not in ',#'+close: i+=1
                    parts.append(text[start:i].strip())
                while i<len(text) and text[i].isspace(): i+=1
                if i<len(text) and text[i]=='#': i+=1;continue
                break
            fields[name]=''.join(parts)
        entries.append({'key':key,'type':kind,**fields});cursor=i
    return entries
