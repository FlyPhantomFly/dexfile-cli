import os, re, shutil, subprocess, json
from pathlib import Path

# .opencode/skills/dexfile/scripts/verify.py -> .opencode/skills/dexfile
DOCS = Path(__file__).resolve().parents[1]
# repo root is four levels above the script (scripts -> dexfile -> skills -> .opencode -> repo)
REPO = Path(__file__).resolve().parents[4]
JAR = REPO / "build" / "libs" / "dexfile-cli.jar"
JAVAP = os.environ.get("JAVAP") or shutil.which("javap") or "javap"
TV = {'E', 'T', 'D', 'K', 'V', 'R', 'S', 'A', 'C', 'M', 'X'}
MODS = ('public', 'protected', 'private', 'static', 'abstract', 'final', 'sealed',
        'non-sealed', 'transient', 'volatile', 'default')
FQN = re.compile(r'^(?:[a-z][\w]*\.)+[A-Z$_][\w$]*(?:\.[A-Z$_][\w$]*)*$')

def parse_docs():
    types, cur = {}, None
    for f in sorted(list(DOCS.glob("references/*.md")) + [DOCS / "SKILL.md"]):
        for line in f.read_text().splitlines():
            m = re.match(r'^###?\s+`?([\w.$]+)`?\s*$', line.strip())
            if m and FQN.match(m.group(1)):
                cur = m.group(1)
                types.setdefault(cur, [])
            elif cur and line.startswith('| `'):
                sig = line.split('`')[1].strip()
                if re.match(r'^(public|protected|private|static|abstract|final|sealed|default)\b', sig):
                    types[cur].append((f.name, sig))
    return types

def javap_class(fqn):
    parts = fqn.split('.')
    for n in range(0, min(4, len(parts))):
        if n == 0:
            cand = fqn
        else:
            cand = '.'.join(parts[:-n]) + '$' + '$'.join(parts[-n:])
        p = subprocess.run([JAVAP, "-classpath", JAR, cand], capture_output=True, text=True)
        if p.returncode == 0:
            return cand, p.stdout
    return None, None

HEADER_SUPER = re.compile(r'(?:extends|implements)\s+([\w.$]+)')

def javap_chain(fqn, seen=None):
    """Declared members of a type plus its supertypes/interfaces.

    The model's concrete collections inherit default methods (IndexedMap.isEmpty)
    and declare Object methods on a package-private base, so a declared-only
    check reports false mismatches. Walk the javap header's extends/implements.
    """
    if seen is None:
        seen = set()
    cand, out = javap_class(fqn)
    if out is None:
        return None
    if cand in seen:
        return set()
    seen.add(cand)
    members = parse_javap(out)
    header = out.split('{', 1)[0]
    header = re.sub(r'<[^<>]*>', '', header)
    for base in HEADER_SUPER.findall(header):
        base = base.strip().rstrip(',')
        if base == 'java.lang.Object':
            continue
        sub = javap_chain(base, seen)
        if sub:
            members |= sub
    return members

def strip_tok(t):
    return re.split(r'[.$]', t)[-1] if ('.' in t or '$' in t) else t

def canon_ret(ret):
    out = []
    for t in ret.split():
        t = strip_tok(t)
        out.append('TV' if t in TV else ('TV?' if t == 'Object' else t))
    return ' '.join(out)

def tokenize(sig):
    sig = sig.strip().rstrip(';').strip()
    for _ in range(4):
        sig = re.sub(r'<[^<>]*>', '', sig)
    sig = sig.replace('synchronized ', '')
    m = re.match(r'^(.*?)\((.*)\)$', sig)
    if m:
        head, params = m.group(1).strip(), m.group(2).strip()
        if params:
            ptypes = []
            for grp in params.split(','):
                toks = grp.strip().split()
                if len(toks) > 1:
                    toks = toks[:-1]
                ptypes.append(' '.join(toks))
            params = ', '.join(ptypes)
        words = head.split()
        name = words[-1].split('(')[0]
        mmods = tuple(sorted(t for t in words[:-1] if t in MODS))
        ret = ' '.join(t for t in words[:-1] if t not in MODS)
        return ('method', mmods, canon_ret(ret), name, params)
    words = sig.split()
    if len(words) < 2:
        return None
    mmods = tuple(sorted(t for t in words if t in MODS))
    rest = [t for t in words if t not in MODS]
    return ('field', mmods, canon_ret(' '.join(rest[:-1])), rest[-1], '')

def simplify(t):
    kind, mods, ret, name, params = t
    name = strip_tok(name)
    if params:
        params = ', '.join(' '.join('TV' if tok in TV else strip_tok(tok)
                                    for tok in p.split())
                            for p in params.split(','))
    return (kind, frozenset(mods), ret, name, params)

def ret_loose(d, r):
    if d == r:
        return True
    dt, rt = d.split(), r.split()
    return ('TV' in dt and 'TV?' in rt) or ('TV' in rt and 'TV?' in dt)

def parse_javap(out):
    members = set()
    for line in out.splitlines():
        line = line.strip().rstrip(';').strip()
        if not re.match(r'^(public|protected|private)\b', line):
            continue
        if re.search(r'\b(class|interface|enum|record)\b', line) and '(' not in line:
            continue
        t = tokenize(line)
        if t:
            members.add(simplify(t))
    return members

docs = parse_docs()
rep = {"types_doc": len(docs), "sigs_doc": sum(len(v) for v in docs.values()),
       "ok": 0, "mismatches": [], "missing_types": [], "checked_types": 0}
for fqn, sigs in sorted(docs.items()):
    real = javap_chain(fqn)
    if real is None:
        rep["missing_types"].append(fqn)
        continue
    rep["checked_types"] += 1
    for fname, sig in sigs:
        s = simplify(tokenize(sig))
        if s in real:
            rep["ok"] += 1
            continue
        alt = (s[0], frozenset(), s[2], s[3], s[4])
        hit = any(m[0] == alt[0] and m[3] == alt[3] and m[4] == alt[4]
                  and ret_loose(alt[2], m[2]) for m in real)
        if hit:
            rep["ok"] += 1
        else:
            rep["mismatches"].append({"type": fqn, "file": fname, "doc": sig})

print(json.dumps({k: v for k, v in rep.items() if k != "mismatches"}, indent=1))
print(f"\nmismatches: {len(rep['mismatches'])}")
for m in rep["mismatches"]:
    print(f"  {m['type']}  <-  {m['doc']}  ({m['file']})")
if rep["missing_types"]:
    print("\nmissing types:")
    for t in rep["missing_types"]:
        print("  " + t)
