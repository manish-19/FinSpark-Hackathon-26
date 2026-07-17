"""Deterministic static application security testing (SAST) engine.

Pattern-based rules across languages, secret detection (pattern + Shannon
entropy + allowlist), Infrastructure-as-Code checks, and dependency-manifest
review. Every finding carries a CWE id, an OWASP Top-10 category, a file:line
anchor, a code snippet, and a remediation.

This is intentionally deterministic (no LLM in the correctness path) so results
are reproducible and auditable — the same guarantee as the rest of CausalRed.
An optional LLM business-logic pass can be layered on top later via explain.py.
"""
from __future__ import annotations

import math
import re
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone

from .models import CodeFinding, CodeScanResult, OwaspItem, Severity, SEVERITY_WEIGHT
from .owasp import OWASP_2021

MAX_PER_RULE_FILE = 15


# --------------------------------------------------------------------------- #
#  Secret detection
# --------------------------------------------------------------------------- #
# (name, pattern, severity, exploit_impact) — impact makes the "prove exploitability" explicit.
SECRET_PATTERNS: list[tuple[str, re.Pattern, Severity, str]] = [
    ("AWS access key id", re.compile(r"AKIA[0-9A-Z]{16}"), Severity.critical,
     "Authenticate to the AWS account → read/exfiltrate S3, spin up resources, pivot."),
    ("AWS secret access key",
     re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})"), Severity.critical,
     "Full programmatic AWS access when paired with the key id → account takeover."),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"), Severity.critical,
     "Read/write source, CI secrets and releases → supply-chain compromise."),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}"), Severity.high,
     "Call Google/Maps/GCP APIs on the org's bill; may unlock further GCP access."),
    ("GCP service account key", re.compile(r'"type"\s*:\s*"service_account"'), Severity.critical,
     "Impersonate a GCP service account → access cloud resources & data."),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), Severity.high,
     "Read internal channels/files and post as the workspace."),
    ("Stripe secret key", re.compile(r"(?:sk|rk)_live_[0-9a-zA-Z]{24,}"), Severity.critical,
     "Move money: create charges/refunds, read customer & payout data."),
    ("Razorpay key", re.compile(r"rzp_(?:live|test)_[A-Za-z0-9]{10,}"), Severity.critical,
     "Access the payment gateway → initiate/refund payments, read transactions."),
    ("Azure storage connection string",
     re.compile(r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}"),
     Severity.critical, "Full read/write to the Azure storage account → data exfiltration."),
    ("Database credentials (URI)",
     re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:@/\s]+:([^@/\s]{3,})@"),
     Severity.critical, "Direct database access → exfiltrate or tamper with all records."),
    ("Database password (env)",
     re.compile(r"(?i)(?:DB_PASSWORD|DATABASE_PASSWORD|MYSQL_PWD|POSTGRES_PASSWORD|MONGO_PASSWORD)"
                r"\s*[:=]\s*[\"']?([^\"'\s]{4,})"), Severity.high,
     "Authenticate to the database → read/modify sensitive data."),
    ("JWT signing secret",
     re.compile(r"(?i)(?:jwt[_-]?secret|jwt[_-]?key|token[_-]?secret|signing[_-]?key)"
                r"\s*[:=]\s*[\"']([^\"']{8,})[\"']"), Severity.critical,
     "Forge arbitrary JWTs → impersonate ANY user / escalate to admin."),
    ("Private key block",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), Severity.critical,
     "Decrypt traffic, sign as the server, or authenticate as the key owner."),
    ("JSON Web Token",
     re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}"), Severity.medium,
     "If still valid, replay to access the holder's session."),
]
_GENERIC_SECRET = re.compile(
    r"(?i)(secret|token|api[_-]?key|apikey|password|passwd|access[_-]?key|private[_-]?key)"
    r"\s*[:=]\s*[\"']([^\"']{12,})[\"']")
_ALLOW = ("example", "changeme", "your_", "yourkey", "placeholder", "dummy", "sample",
          "test", "xxxx", "0000", "redacted", "<", "{{", "${", "process.env",
          "os.environ", "getenv", "null", "none", "password", "changethis")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _looks_placeholder(v: str) -> bool:
    low = v.lower()
    return any(a in low for a in _ALLOW)


# --------------------------------------------------------------------------- #
#  Language-tagged vulnerability rules
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    category: str
    cwe: str
    owasp: str
    pattern: re.Pattern
    exts: frozenset  # empty = all languages
    remediation: str
    confidence: str = "medium"


def R(rid, title, sev, cat, cwe, owasp, rx, exts, fix, conf="medium"):
    return Rule(rid, title, sev, cat, cwe, owasp, re.compile(rx), frozenset(exts), fix, conf)


RULES: list[Rule] = [
    # ---- Injection / code execution ----
    R("py-eval-exec", "Dynamic code execution (eval/exec)", Severity.high, "Injection",
      "CWE-95", "A03", r"\b(?:eval|exec)\s*\(", {"py"},
      "Avoid eval/exec on any untrusted input; use explicit parsing/dispatch.", "high"),
    R("py-os-system", "OS command execution", Severity.high, "Injection",
      "CWE-78", "A03", r"\bos\.system\s*\(", {"py"},
      "Use subprocess with an argument list and shell=False.", "high"),
    R("py-shell-true", "subprocess shell=True", Severity.high, "Injection",
      "CWE-78", "A03", r"subprocess\.(?:call|run|Popen|check_output)\([^)]*shell\s*=\s*True",
      {"py"}, "Pass args as a list and keep shell=False.", "high"),
    R("py-pickle", "Insecure deserialization (pickle)", Severity.high, "Deserialization",
      "CWE-502", "A08", r"\bpickle\.loads?\s*\(", {"py"},
      "Never unpickle untrusted data; use JSON or a signed format.", "high"),
    R("py-yaml-load", "Unsafe yaml.load", Severity.high, "Deserialization",
      "CWE-502", "A08", r"yaml\.load\s*\((?![^)]*SafeLoader)", {"py"},
      "Use yaml.safe_load().", "medium"),
    R("py-sqli", "Possible SQL injection (string-built query)", Severity.high, "Injection",
      "CWE-89", "A03",
      r"(?:execute|executemany)\s*\(\s*f?[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE|FROM)"
      r"[^\"']*[\"']?\s*(?:%|\+|\.format|f[\"'])", {"py"},
      "Use parameterized queries (bind params), never string concatenation.", "medium"),
    R("js-eval", "Dynamic code execution (eval)", Severity.high, "Injection",
      "CWE-95", "A03", r"\beval\s*\(", {"js", "jsx", "ts", "tsx"},
      "Remove eval; parse data explicitly.", "high"),
    R("js-child-exec", "OS command execution (child_process)", Severity.high, "Injection",
      "CWE-78", "A03", r"child_process\.(?:exec|execSync)\s*\(", {"js", "jsx", "ts", "tsx"},
      "Use execFile/spawn with an argument array.", "high"),
    R("js-innerhtml", "Possible DOM XSS (innerHTML)", Severity.medium, "Injection",
      "CWE-79", "A03", r"\.innerHTML\s*=", {"js", "jsx", "ts", "tsx", "html"},
      "Use textContent or a sanitizer (DOMPurify).", "low"),
    R("js-dangerous-html", "React dangerouslySetInnerHTML", Severity.medium, "Injection",
      "CWE-79", "A03", r"dangerouslySetInnerHTML", {"jsx", "tsx"},
      "Sanitize HTML before injecting; prefer text.", "medium"),
    R("php-exec", "PHP command/code execution", Severity.high, "Injection",
      "CWE-78", "A03", r"\b(?:eval|system|exec|shell_exec|passthru|popen)\s*\(", {"php"},
      "Avoid shell execution on user input; use escapeshellarg or safe APIs.", "high"),
    R("php-unserialize", "PHP insecure deserialization", Severity.high, "Deserialization",
      "CWE-502", "A08", r"\bunserialize\s*\(", {"php"},
      "Use json_decode; never unserialize untrusted data.", "medium"),
    R("java-exec", "Java OS command execution", Severity.high, "Injection",
      "CWE-78", "A03", r"Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder", {"java"},
      "Avoid Runtime.exec on user input; validate strictly.", "high"),
    R("java-deserial", "Java insecure deserialization", Severity.high, "Deserialization",
      "CWE-502", "A08", r"new\s+ObjectInputStream", {"java"},
      "Avoid native deserialization of untrusted data.", "medium"),
    R("go-exec-sprintf", "Go command injection", Severity.high, "Injection",
      "CWE-78", "A03", r"exec\.Command\([^)]*fmt\.Sprintf", {"go"},
      "Pass args separately; never format shell strings.", "medium"),
    # ---- Cryptography / transport ----
    R("weak-hash", "Weak hash algorithm (MD5/SHA1)", Severity.medium, "Crypto",
      "CWE-327", "A02",
      r"hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"|\bmd5\s*\(",
      set(), "Use SHA-256+ ; for passwords use bcrypt/argon2.", "medium"),
    R("tls-verify-off-py", "TLS certificate verification disabled", Severity.high, "Crypto",
      "CWE-295", "A02", r"verify\s*=\s*False|ssl\._create_unverified_context|CERT_NONE", {"py"},
      "Enable certificate verification in production.", "high"),
    R("tls-verify-off-go", "TLS verification disabled (InsecureSkipVerify)", Severity.high,
      "Crypto", "CWE-295", "A02", r"InsecureSkipVerify\s*:\s*true", {"go"},
      "Do not disable certificate verification.", "high"),
    R("tls-verify-off-node", "TLS verification disabled", Severity.high, "Crypto",
      "CWE-295", "A02", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0",
      {"js", "jsx", "ts", "tsx"}, "Keep rejectUnauthorized true.", "high"),
    R("insecure-random", "Insecure randomness for security use", Severity.low, "Crypto",
      "CWE-330", "A02", r"Math\.random\s*\(|random\.random\s*\(|new\s+Random\s*\(", set(),
      "Use a CSPRNG (secrets, crypto.randomBytes, SecureRandom) for tokens.", "low"),
    # ---- Misconfiguration ----
    R("hardcoded-cred", "Hardcoded credential", Severity.high, "Secret",
      "CWE-798", "A07",
      r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*[\"'][^\"'\s]{6,}[\"']",
      set(), "Move secrets to env vars / a secrets manager.", "low"),
    R("debug-true", "Debug mode enabled", Severity.medium, "Misconfig",
      "CWE-489", "A05", r"(?i)\bdebug\s*=\s*True|app\.run\([^)]*debug\s*=\s*True", {"py"},
      "Disable debug in production.", "medium"),
    R("cors-wildcard", "Permissive CORS (wildcard origin)", Severity.medium, "Misconfig",
      "CWE-942", "A05",
      r"(?i)access-control-allow-origin[\"'\s:]+\*|origin\s*:\s*[\"']\*[\"']", set(),
      "Reflect an allow-list of trusted origins, never '*' with credentials.", "medium"),
    R("jwt-none", "JWT 'none' algorithm / verification off", Severity.high, "Auth",
      "CWE-347", "A02", r"(?i)algorithm[s]?\s*[:=]\s*[\"']?none|verify\s*:\s*false", set(),
      "Pin a strong algorithm and always verify signatures.", "low"),
    R("http-cleartext", "Cleartext HTTP URL", Severity.low, "Transport",
      "CWE-319", "A02", r"http://(?!localhost|127\.0\.0\.1|schemas?\.)", set(),
      "Use HTTPS for all external endpoints.", "low"),
    # ---- Infrastructure as Code ----
    R("docker-latest", "Docker image pinned to :latest", Severity.low, "IaC",
      "CWE-1104", "A06", r"(?im)^\s*FROM\s+\S+:latest", {"dockerfile"},
      "Pin a specific, digest-based image tag.", "medium"),
    R("docker-curl-sh", "Pipe-to-shell install", Severity.medium, "IaC",
      "CWE-494", "A08", r"(?i)(?:curl|wget)\s+[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh)\b",
      {"dockerfile", "sh", "bash"}, "Download, verify checksum, then execute.", "medium"),
    R("gha-script-injection", "GitHub Actions script injection", Severity.high, "IaC",
      "CWE-94", "A03",
      r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|head_ref)", {"yml", "yaml"},
      "Never interpolate event data into run:; pass via env and quote.", "medium"),
    R("k8s-privileged", "Privileged container", Severity.high, "IaC",
      "CWE-250", "A05", r"privileged\s*:\s*true", {"yml", "yaml"},
      "Drop privileged; use least-privilege securityContext.", "medium"),
]

_EXT_LANG = {
    "py": "Python", "js": "JavaScript", "jsx": "JavaScript", "ts": "TypeScript",
    "tsx": "TypeScript", "java": "Java", "go": "Go", "rb": "Ruby", "php": "PHP",
    "cs": "C#", "cpp": "C++", "c": "C", "rs": "Rust", "kt": "Kotlin", "sh": "Shell",
    "yml": "YAML", "yaml": "YAML", "tf": "Terraform", "sql": "SQL", "html": "HTML",
}


def _ext(path: str) -> str:
    base = path.replace("\\", "/").split("/")[-1].lower()
    if base == "dockerfile" or base.endswith(".dockerfile"):
        return "dockerfile"
    return base.rsplit(".", 1)[-1] if "." in base else ""


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _snippet(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    line = text[start: end if end != -1 else len(text)].strip()
    return line[:200]


def _scan_secrets(path: str, text: str) -> list[CodeFinding]:
    out: list[CodeFinding] = []
    for name, rx, sev, impact in SECRET_PATTERNS:
        for m in rx.finditer(text):
            out.append(CodeFinding(
                id=f"secret-{uuid.uuid4().hex[:8]}", rule="secret-pattern",
                title=f"Hardcoded secret: {name}", severity=sev, category="Secret",
                cwe="CWE-798", owasp="A07", file=path, line=_line_of(text, m.start()),
                snippet=re.sub(r"(?<=.{6}).", "*", _snippet(text, m.start()))[:200],
                remediation="Rotate this credential and load it from a secrets manager / env var.",
                confidence="high", exploit_impact=impact))
            if len([f for f in out if f.file == path]) > MAX_PER_RULE_FILE:
                break
    for m in _GENERIC_SECRET.finditer(text):
        val = m.group(2)
        if _looks_placeholder(val) or _entropy(val) < 3.5:
            continue
        out.append(CodeFinding(
            id=f"secret-{uuid.uuid4().hex[:8]}", rule="secret-entropy",
            title=f"Likely hardcoded secret in '{m.group(1)}'", severity=Severity.high,
            category="Secret", cwe="CWE-798", owasp="A07", file=path,
            line=_line_of(text, m.start()),
            snippet=re.sub(r"(?<=.{6}).", "*", _snippet(text, m.start()))[:200],
            remediation="Move to an env var / secrets manager; rotate if real.",
            confidence="medium"))
    return out


def _scan_rules(path: str, text: str, ext: str) -> list[CodeFinding]:
    out: list[CodeFinding] = []
    for rule in RULES:
        if rule.exts and ext not in rule.exts:
            continue
        hits = 0
        for m in rule.pattern.finditer(text):
            out.append(CodeFinding(
                id=f"{rule.id}-{uuid.uuid4().hex[:6]}", rule=rule.id, title=rule.title,
                severity=rule.severity, category=rule.category, cwe=rule.cwe, owasp=rule.owasp,
                file=path, line=_line_of(text, m.start()), snippet=_snippet(text, m.start()),
                remediation=rule.remediation, confidence=rule.confidence))
            hits += 1
            if hits >= MAX_PER_RULE_FILE:
                break
    return out


def _scan_manifests(path: str, text: str) -> list[CodeFinding]:
    base = path.replace("\\", "/").split("/")[-1].lower()
    out: list[CodeFinding] = []
    if base == "requirements.txt":
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if s and not s.startswith("#") and "==" not in s and not s.startswith("-"):
                out.append(CodeFinding(
                    id=f"dep-unpinned-{uuid.uuid4().hex[:6]}", rule="dep-unpinned",
                    title=f"Unpinned dependency: {s}", severity=Severity.low, category="Deps",
                    cwe="CWE-1104", owasp="A06", file=path, line=i, snippet=s[:200],
                    remediation="Pin exact versions (==) and use a lockfile for reproducible builds.",
                    confidence="medium"))
    if base in {".env", ".env.local", ".env.production"}:
        out.append(CodeFinding(
            id=f"env-committed-{uuid.uuid4().hex[:6]}", rule="env-committed",
            title="Environment file committed to the repository", severity=Severity.high,
            category="Secret", cwe="CWE-540", owasp="A05", file=path, line=1,
            snippet="(.env present in source tree)",
            remediation="Remove from VCS, add to .gitignore, rotate any exposed secrets.",
            confidence="high"))
    return out


def _grade(score: int) -> str:
    return ("A" if score < 10 else "B" if score < 25 else
            "C" if score < 45 else "D" if score < 70 else "F")


def _owasp_coverage(findings: list[CodeFinding]) -> list[OwaspItem]:
    hit: dict[str, list[str]] = {}
    for f in findings:
        if f.owasp:
            hit.setdefault(f.owasp, []).append(f.id)
    return [
        OwaspItem(id=cid, name=name, status="at_risk" if hit.get(cid) else "ok",
                  finding_ids=hit.get(cid, []),
                  note=f"{len(hit.get(cid, []))} issue(s)" if hit.get(cid) else "No issues.")
        for cid, name in OWASP_2021
    ]


def analyze(source: str, files: dict[str, str], total_files: int | None = None) -> CodeScanResult:
    findings: list[CodeFinding] = []
    langs: Counter = Counter()

    for path, text in files.items():
        ext = _ext(path)
        if ext in _EXT_LANG:
            langs[_EXT_LANG[ext]] += 1
        findings += _scan_secrets(path, text)
        findings += _scan_rules(path, text, ext)
        findings += _scan_manifests(path, text)

    order = {Severity.critical: 0, Severity.high: 1, Severity.medium: 2,
             Severity.low: 3, Severity.info: 4}
    findings.sort(key=lambda f: (order[f.severity], f.file, f.line))

    raw = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    crit = sum(1 for f in findings if f.severity == Severity.critical)
    score = min(100, raw + crit * 8)
    summary = Counter(f.severity.value for f in findings)

    return CodeScanResult(
        id=uuid.uuid4().hex[:12], source=source, created_at=datetime.now(timezone.utc),
        files_scanned=len(files), total_files=total_files or len(files),
        languages=dict(langs), risk_score=int(score), grade=_grade(score),
        findings=findings, summary=dict(summary), owasp=_owasp_coverage(findings),
    )
