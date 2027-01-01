#!/usr/bin/env python3
"""Fail-closed Git hook: inspect Git objects, not working-tree files; never print credentials."""
import re
import subprocess
import sys
from pathlib import PurePosixPath

SECRET_FILENAME = re.compile(r"^(?:\.env(?:\..*)?|\.envrc|\.npmrc|\.pypirc|\.netrc|\.git-credentials|id_(?:rsa|ecdsa|ed25519)(?:\.pub)?|credentials(?:\.[^.]+)?|secrets?(?:\.[^.]+)?|.+\.(?:pem|key|p8|p12|pfx|kdbx|keychain|sqlite3?|db))$", re.I)
TEMPLATE = re.compile(r"^\.env\.(?:example|sample|template)$", re.I)
PATTERNS = [
    ("private-key header", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("GitHub credential", re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("AWS access key", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(rb"\bAIza[A-Za-z0-9_-]{35}\b")),
    ("OpenAI-like key", re.compile(rb"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}\b")),
    ("Slack credential", re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{15,}\b")),
    ("Stripe secret", re.compile(rb"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("Supabase secret", re.compile(rb"\bsb_secret_[A-Za-z0-9_-]{20,}\b")),
    ("JWT", re.compile(rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}\b")),
    ("credential URL", re.compile(rb"\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s/:@'\"]{1,80}:[^\s/@'\"]{5,150}@", re.I)),
]
# Build scanner signatures in code, not actual secret values.
PLACEHOLDER = re.compile(rb"^(?:|<[^>]+>|\$\{[^}]+\}|YOUR_[A-Z0-9_]+|REPLACE_ME|CHANGEME|EXAMPLE|PLACEHOLDER)$", re.I)
ASSIGNMENT = re.compile(rb"(?i)^[ \t]*(?:export[ \t]+)?[A-Z_][A-Z0-9_]*[ \t]*=[ \t]*(.*)$")
MAX_BLOB = 10 * 1024 * 1024

def git(*args):
    result = subprocess.run(["git", *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
    return result.stdout

def paths(raw):
    return [p.decode("utf-8", "surrogateescape") for p in raw.split(b"\0") if p]

def secret_name(path):
    pp = PurePosixPath(path)
    if any(p.lower() in {".aws", ".ssh", ".gnupg"} for p in pp.parts):
        return True
    return bool(SECRET_FILENAME.fullmatch(pp.name)) and not TEMPLATE.fullmatch(pp.name)

def inspect(path, spec):
    if secret_name(path):
        return "forbidden sensitive filename"
    size = int(git("cat-file", "-s", spec))
    if size > MAX_BLOB:
        # Refuse oversized textual/configuration blobs; do not silently accept.
        if PurePosixPath(path).suffix.lower() in {".txt",".md",".json",".yaml",".yml",".py",".js",".ts",".html",".xml",".cfg",".conf",".ini",".toml",".sh",".ps1",".sql"} or TEMPLATE.fullmatch(PurePosixPath(path).name):
            return "oversized text requires manual review"
        return None
    data = git("cat-file", "blob", spec)
    if TEMPLATE.fullmatch(PurePosixPath(path).name):
        for line in data.splitlines():
            line = line.strip()
            if not line or line.startswith(b"#"):
                continue
            m=ASSIGNMENT.fullmatch(line)
            if not m or not PLACEHOLDER.fullmatch(m.group(1).strip().strip(b"'\"")):
                return "environment template must contain only empty values or placeholders"
    if b"\0" not in data:
        for label, pattern in PATTERNS:
            if pattern.search(data):
                return label
    return None

def check_files(names, prefix):
    blocked = False
    for path in names:
        problem=inspect(path, prefix + path)
        if problem:
            print(f"Blocked {path!r}: {problem}", file=sys.stderr)
            blocked=True
    return blocked

def staged():
    names=paths(git("diff","--cached","--name-only","-z","--diff-filter=ACMR"))
    return check_files(names, ":")

def push():
    blocked=False
    seen=set()
    for line in sys.stdin:
        fields=line.split()
        if len(fields)!=4:
            raise ValueError("invalid push protocol")
        _, local, _, remote=fields
        if not re.fullmatch(r"[0-9a-f]{40,64}",local) or not re.fullmatch(r"[0-9a-f]{40,64}",remote):
            raise ValueError("invalid object ID")
        if set(local)=={"0"}:
            continue
        if not set(remote)=={"0"}:
            # Do not suppress missing remote objects: fail closed and fetch before retry.
            revisions=[local+"^{commit}","^"+remote+"^{commit}"]
        else:
            revisions=[local+"^{commit}"]
        for commit in git("rev-list",*revisions).decode("ascii").splitlines():
            if commit in seen:
                continue
            seen.add(commit)
            names=paths(git("diff-tree","--root","-m","--no-commit-id","-r","--name-only","-z","--diff-filter=ACMR",commit))
            blocked |= check_files(set(names),commit+":")
    return blocked

if __name__ == "__main__":
    try:
        if len(sys.argv)!=2 or sys.argv[1] not in {"staged","push"}:
            raise ValueError("invalid mode")
        sys.exit(1 if (staged() if sys.argv[1]=="staged" else push()) else 0)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("Git security guard failed closed; inspect Git and retry. No secrets printed.",file=sys.stderr)
        sys.exit(1)
