#!/usr/bin/env python3
"""Gatekeeper: secrets vault, secrets guard and model-routing config.

Keeps real credentials (server IPs, DB endpoints, .env values, API keys) in a
local file that the AI agent never reads. The agent only ever sees
placeholders such as {{SERVER_IP}}; this script swaps the real values in when a
command runs and masks them again in anything printed back.

User commands (run these in your own terminal):
  python3 .gatekeeper/vault.py init                   set up .gatekeeper/ in this project
  python3 .gatekeeper/vault.py set NAME               store a secret (typed hidden)
  python3 .gatekeeper/vault.py list                   show stored names (never values)
  python3 .gatekeeper/vault.py remove NAME            delete a secret
  python3 .gatekeeper/vault.py doctor                 check the guard setup (pop-up, auto-send, permissions)
  python3 .gatekeeper/vault.py mode [ask|auto|manual|off]
                                               what to do when a message has secrets:
                                               ask = pop-up each time (default),
                                               auto = rewrite + copy to clipboard,
                                               manual = you rewrite it, off = no guard
  python3 .gatekeeper/vault.py reveal FILE            write FILE with real values to
                                               FILE.revealed.<ext> for you to open

Agent-safe commands (output never contains real values):
  python3 .gatekeeper/vault.py run -- "<command using {{NAME}} or $NAME>"
  python3 .gatekeeper/vault.py render TEMPLATE OUT    fill {{NAME}} placeholders into OUT
  python3 .gatekeeper/vault.py import FILE            move a dotenv file's values into the
                                               vault and write FILE.template
  python3 .gatekeeper/vault.py mask FILE              replace leaked real values in FILE
                                               with placeholders
  python3 .gatekeeper/vault.py scan FILE              report secrets found in FILE (names only)

Switching the guard (agent-safe, also available as /gatekeeper:disable and /gatekeeper:enable):
  python3 .gatekeeper/vault.py disable                turn Gatekeeper off for this project
  python3 .gatekeeper/vault.py enable                 turn it back on (previous mode)
  python3 .gatekeeper/vault.py status                 on/off, protected categories, allow list

Seeing Claude's output with real values (or type #guard-reveal in Claude Code):
  python3 .gatekeeper/vault.py last                   print Claude's last reply with real values
  python3 .gatekeeper/vault.py showreal [on|off]      show real values in Claude's replies on your
                                               screen (on by default; Claude still sees placeholders)
  python3 .gatekeeper/vault.py autoreveal [on|off]    also copy each reply's commands to the clipboard
                                               with real values (off by default)

Un-gatekeeping (or send a message starting with #guard-allow VALUE):
  python3 .gatekeeper/vault.py allow VALUE...         never gatekeep VALUE: a domain (covers its
                                               subdomains), *.domain, URL, IP or CIDR range
  python3 .gatekeeper/vault.py unallow VALUE...       gatekeep it again
  python3 .gatekeeper/vault.py protect [CAT on|off]   switch a whole category: ips, private_ips,
                                               rds, endpoints, domains, secrets, public_domains

Model routing (saved in .gatekeeper/config.json):
  python3 .gatekeeper/vault.py models                 show the saved choice
  python3 .gatekeeper/vault.py models set research=opus execute=sonnet quick=haiku mode=auto
                                               mode: auto (hand work to helpers on those
                                               models), suggest (recommend /model switches)
                                               or off (no routing)
  python3 .gatekeeper/vault.py models reset           ask again next session

Hook entry points (used by the Claude Code plugin):
  vault.py hook-session   SessionStart: guard status + model routing for Claude
  vault.py hook-prompt    UserPromptSubmit gatekeeper
  vault.py hook-tool      PreToolUse gatekeeper
  vault.py hook-stop      Stop: keep the reply with real values for the user (and copy commands if on)
  vault.py hook-display   MessageDisplay: show real values on screen (display only)
"""
import fnmatch
import getpass
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

VAULT_DIR = ".gatekeeper"
VAULT_FILE = "vault.json"
CONFIG_FILE = "config.json"
ALLOW_FILE = "guard-allow.txt"
BYPASS_TAG = "#guard-off"
PLACEHOLDER_RE = re.compile(r"\{\{([A-Z][A-Z0-9_]*)\}\}")
NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")

# ---------------------------------------------------------------- locations


def project_root(start=None):
    env_root = os.environ.get("CLAUDE_PROJECT_DIR")
    if env_root and os.path.isdir(env_root):
        return env_root
    cur = os.path.abspath(start or os.getcwd())
    while True:
        if os.path.isdir(os.path.join(cur, VAULT_DIR)):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return os.path.abspath(start or os.getcwd())
        cur = parent


def vault_dir(root):
    return os.path.join(root, VAULT_DIR)


def ensure_vault_dir(root):
    d = vault_dir(root)
    os.makedirs(d, exist_ok=True)
    gi = os.path.join(d, ".gitignore")
    if not os.path.exists(gi):
        with open(gi, "w") as f:
            f.write("# Never commit real secrets\nvault.json\nguard.log\n.autosend\n*.revealed.*\n")
    script = os.path.join(d, "vault.py")
    if not os.path.exists(script) and os.path.abspath(script) != os.path.abspath(__file__):
        try:
            shutil.copyfile(os.path.abspath(__file__), script)
            os.chmod(script, 0o755)
        except OSError:
            pass
    cfg = os.path.join(d, CONFIG_FILE)
    if not os.path.exists(cfg):
        with open(cfg, "w") as f:
            json.dump({"guard": True, "mode": "ask"}, f, indent=2)
    root_gi = os.path.join(root, ".gitignore")
    wanted = [".gatekeeper/vault.json", "*.revealed.*", ".env", ".env.*", "!.env.example", "!.env.template"]
    existing = ""
    if os.path.exists(root_gi):
        with open(root_gi) as f:
            existing = f.read()
    missing = [w for w in wanted if w not in existing.splitlines()]
    if missing:
        with open(root_gi, "a") as f:
            if existing and not existing.endswith("\n"):
                f.write("\n")
            f.write("# Gatekeeper secrets guard\n" + "\n".join(missing) + "\n")
    return d


def load_vault(root):
    p = os.path.join(vault_dir(root), VAULT_FILE)
    if not os.path.exists(p):
        return {}
    try:
        with open(p) as f:
            data = json.load(f)
        return {k: str(v) for k, v in data.items() if NAME_RE.match(k)}
    except (OSError, ValueError):
        return {}


def save_vault(root, data):
    d = ensure_vault_dir(root)
    p = os.path.join(d, VAULT_FILE)
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def load_config(root):
    p = os.path.join(vault_dir(root), CONFIG_FILE)
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def load_allowlist(root):
    p = os.path.join(vault_dir(root), ALLOW_FILE)
    try:
        with open(p) as f:
            return {line.strip() for line in f if line.strip() and not line.startswith("#")}
    except OSError:
        return set()


PROTECT_KEYS = ("ips", "private_ips", "rds", "endpoints", "domains", "secrets", "public_domains")
DEFAULT_PROTECT = {"ips": True, "private_ips": True, "rds": True, "endpoints": True, "domains": True,
                   "secrets": True, "public_domains": False}
PROTECT_HELP = {
    "ips": "public IP addresses (78.23.42.3)",
    "private_ips": "private IP addresses (10.x, 172.16-31.x, 192.168.x)",
    "rds": "RDS and other database endpoints (x.rds.amazonaws.com, db.yourcompany.com, *.mongodb.net)",
    "endpoints": "hosts inside URLs and SSH targets (https://api.yourcompany.com/v1, root@server)",
    "domains": "any other domain name (yourcompany.com, staging.yourapp.in)",
    "secrets": "passwords, tokens, API keys, private keys, KEY=value secrets, connection strings",
    "public_domains": "well-known public sites (github.com, npmjs.com, google.com, ...); off = let them through",
}


def get_protect(root):
    p = dict(DEFAULT_PROTECT)
    cfg = load_config(root).get("protect")
    if isinstance(cfg, dict):
        p.update({k: bool(v) for k, v in cfg.items() if k in DEFAULT_PROTECT})
    return p


def set_protect(root, key, on):
    d = ensure_vault_dir(root)
    cfg = load_config(root)
    prot = cfg.get("protect") if isinstance(cfg.get("protect"), dict) else {}
    prot[key] = bool(on)
    cfg["protect"] = prot
    with open(os.path.join(d, CONFIG_FILE), "w") as f:
        json.dump(cfg, f, indent=2)


def _host_of(value):
    """'https://user@api.x.com:8443/v1?q' -> 'api.x.com'; '78.23.42.3:5432' -> '78.23.42.3'."""
    v = value.strip().lower()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)
    v = v.split("@", 1)[-1] if "@" in v.split("/", 1)[0] else v
    v = re.split(r"[/?#\s]", v, maxsplit=1)[0]
    if v.count(":") == 1:
        v = v.split(":", 1)[0]
    return v.strip(".")


def is_allowed(value, allow):
    """True if VALUE is let through by guard-allow.txt.

    Entries can be an exact value, a domain (also covers its subdomains: 'yourapp.in' lets
    'api.yourapp.in' through), '*.domain', a URL (its host is used), an IP, or an IP range in
    CIDR form ('10.0.0.0/8')."""
    if not allow:
        return False
    if value in allow or value.lower() in allow:
        return True
    host = _host_of(value)
    ip = None
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host or ""):
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
    for entry in allow:
        e = entry.strip().lower()
        if not e:
            continue
        if ip is not None and re.fullmatch(r"[\d.]+/\d{1,2}", e):
            try:
                if ip in ipaddress.ip_network(e, strict=False):
                    return True
            except ValueError:
                pass
            continue
        eh = _host_of(e)
        if eh.startswith("*."):
            eh = eh[2:]
        if host and eh and (host == eh or (ip is None and host.endswith("." + eh))):
            return True
    return False


def add_allow(root, values):
    d = ensure_vault_dir(root)
    current = load_allowlist(root)
    added = [v for v in values if v and v not in current]
    if added:
        with open(os.path.join(d, ALLOW_FILE), "a") as f:
            for v in added:
                f.write(v + "\n")
    return added


def remove_allow(root, values):
    p = os.path.join(vault_dir(root), ALLOW_FILE)
    try:
        with open(p) as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    drop = {v.strip().lower() for v in values}
    kept = [l for l in lines if l.strip().lower() not in drop]
    removed = [l for l in lines if l.strip().lower() in drop]
    with open(p, "w") as f:
        f.write("\n".join(kept) + ("\n" if kept else ""))
    return removed


def still_in_vault(root, values, allow=None):
    """Vault entries whose value is now allowed (they stay masked in command output until removed)."""
    vault = load_vault(root)
    allow = set(allow if allow is not None else load_allowlist(root))
    return sorted(n for n, v in vault.items() if is_allowed(v, allow))


# ---------------------------------------------------------------- masking


def substitute(text, vault, quote=False):
    missing = []

    def repl(m):
        name = m.group(1)
        if name not in vault:
            missing.append(name)
            return m.group(0)
        return shlex.quote(vault[name]) if quote else vault[name]

    return PLACEHOLDER_RE.sub(repl, text), missing


def mask(text, vault):
    # Longest values first so a value inside another is not half-masked.
    for name, value in sorted(vault.items(), key=lambda kv: -len(kv[1])):
        if len(value) >= 4:
            text = text.replace(value, "{{%s}}" % name)
    return text


# ---------------------------------------------------------------- detection

PRIVATE_IP = re.compile(
    r"^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|255\.)"
)
IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?::\d{2,5})?(?![\w.]*\d)")
CRED_URI = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@'\"]+:[^\s@'\"]+@[^\s'\"<>]+")
DB_HOST = re.compile(
    r"\b[\w-]+(?:\.[\w-]+)*\.(?:rds\.amazonaws\.com|cache\.amazonaws\.com|"
    r"database\.windows\.net|documents\.azure\.com|mongodb\.net|supabase\.co|"
    r"pooler\.supabase\.com|neon\.tech|psdb\.cloud|upstash\.io|redis-cloud\.com|"
    r"redislabs\.com|aivencloud\.com|cockroachlabs\.cloud|db\.ondigitalocean\.com|"
    r"elephantsql\.com|firebaseio\.com)\b"
)
HOSTNAME = re.compile(r"(?<![\w@.-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24})(?::(\d{2,5}))?(?![\w-])")
INFRA_WORDS = {
    "rds", "db", "dbs", "database", "databases", "mysql", "mariadb", "postgres", "postgresql", "pg", "psql",
    "mongo", "mongodb", "redis", "sql", "mssql", "sqlserver", "aurora", "elasticache", "cache", "cluster",
    "dynamo", "dynamodb", "cosmos", "cassandra", "couchdb", "elastic", "elasticsearch", "opensearch",
    "rabbit", "rabbitmq", "kafka", "replica", "primary", "writer", "reader", "internal", "private",
    "bastion", "vpn", "jump", "staging", "stage", "prod", "production", "dev", "uat", "qa", "admin",
    "ssh", "sftp", "ftp", "smtp", "vault", "backend", "origin", "ec2", "vm", "node", "worker",
}
DB_WORDS = {"rds", "db", "dbs", "database", "databases", "mysql", "mariadb", "postgres", "postgresql",
            "pg", "psql", "mongo", "mongodb", "redis", "sql", "mssql", "sqlserver", "aurora",
            "elasticache", "cache", "dynamo", "dynamodb", "cosmos", "cassandra", "couchdb", "replica"}
INFRA_SUFFIXES = ("amazonaws.com", "aws.amazon.com", "cloudapp.azure.com", "cloudapp.net",
                  "database.azure.com", "internal", "local", "lan", "corp", "intra")
FILE_EXTENSIONS = {"ts", "tsx", "js", "jsx", "mjs", "cjs", "json", "py", "md", "mdx", "yml", "yaml", "txt",
                   "sql", "env", "prisma", "go", "rb", "php", "java", "kt", "swift", "css", "scss", "html",
                   "sh", "toml", "ini", "cfg", "conf", "lock", "log", "csv", "xml", "vue", "svelte", "rs",
                   "dart", "lua", "pem", "key", "example", "template", "local", "test", "spec", "d"}
DB_PORTS = {"5432", "3306", "27017", "6379", "1433", "1521", "9200", "5672", "9042", "26257", "11211"}


def classify_host(host, port=None):
    """Return "DB_HOST" / "SERVER_HOST" for hostnames that look like private infrastructure, else None."""
    h = host.lower().rstrip(".")
    labels = h.split(".")
    if len(labels) < 2 or labels[-1] in FILE_EXTENSIONS:
        return None
    if port in DB_PORTS:
        return "DB_HOST"
    # Words are checked only left of the registrable domain, so www.mongodb.com or redis.io don't trigger.
    left = labels[:-2] if len(labels) > 2 else []
    parts = {p for lab in left for p in re.split(r"[-_]", lab) if p}
    if parts & DB_WORDS:
        return "DB_HOST"
    if parts & INFRA_WORDS:
        return "SERVER_HOST"
    if any(h == suf or h.endswith("." + suf) for suf in INFRA_SUFFIXES) and left:
        return "SERVER_HOST"
    # Random-looking IDs typical of cloud endpoints, e.g. "jheuhdhu37" in abc.jheuhdhu37.region.host.com
    if len(labels) >= 4 and any(len(l) >= 8 and sum(c.isdigit() for c in l) >= 2 and
                                sum(c.isalpha() for c in l) >= 3 for l in left):
        return "SERVER_HOST"
    return None


CONTEXT_HOST = re.compile(
    r"(?i)\b(?:endpoint|host(?:name)?|server|db|database|rds|redis|mongo(?:db)?|mysql|postgres(?:ql)?|"
    r"cluster|instance|bastion|vps|ec2)\b"
    r"(?:\s+(?:ip|url|address|endpoint|host|hostname|name|domain))?"
    r"\s*(?:is|=|:|-|–|—|at|on|->)?\s*"
    r"([a-zA-Z0-9][a-zA-Z0-9-]*(?:\.[a-zA-Z0-9-]+)+)(?::\d{2,5})?(?![\w.-]*\})"
)


URL_HOST = re.compile(
    r"(?i)\b(?:https?|wss?|ftps?|sftp|grpcs?|tcp|amqps?|mqtts?|nats|ldaps?)://(?:[^\s/@'\"<>]+@)?"
    r"([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::(\d{2,5}))?"
)
SSH_HOST = re.compile(
    r"(?i)(?:\b(?:ssh|scp|sftp|rsync|mosh)\b[^\n]*?\b[\w.-]+@|"
    r"\b(?:root|ubuntu|ec2-user|deploy|admin|centos|debian|azureuser|opc|bitnami|forge|www-data)@)"
    r"([a-z0-9][a-z0-9.-]*\.[a-z]{2,24})\b"
)
COMMON_TLDS = {
    "com", "net", "org", "in", "co", "io", "dev", "app", "ai", "xyz", "tech", "info", "biz", "me", "us", "uk",
    "cloud", "site", "online", "store", "shop", "live", "pro", "gg", "tv", "cc", "eu", "de", "fr", "nl", "au",
    "ca", "sg", "ae", "jp", "nz", "za", "br", "es", "it", "ch", "se", "no", "fi", "dk", "pl", "ru", "cn", "hk",
    "tw", "kr", "id", "my", "ph", "vn", "th", "pk", "bd", "lk", "np", "asia", "global", "agency", "digital",
    "solutions", "services", "systems", "network", "host", "hosting", "website", "space", "world", "today",
    "company", "group", "team", "works", "link", "click", "club", "one", "top", "vip", "edu", "gov", "mil",
    "int", "internal", "lan", "corp", "intra", "localdomain", "news", "media", "studio", "design", "software",
    "codes", "run", "page", "email", "farm", "energy", "solar", "power", "tools", "zone", "center",
}
AMBIGUOUS_TLDS = {"io", "app", "dev", "ai", "me", "info", "run", "page", "link", "one", "top", "host", "id",
                  "tv", "cc", "co", "pro", "zone", "tools", "power", "center", "media", "news", "email"}
CODE_WORDS = {"this", "self", "req", "res", "app", "window", "document", "process", "os", "sys", "console",
              "config", "module", "exports", "props", "state", "user", "data", "request", "response", "err",
              "error", "e", "event", "ctx", "obj", "math", "json", "path", "file", "db", "client", "server",
              "router", "model", "models", "schema", "item", "items", "result", "results", "args", "opts",
              "options", "env", "settings", "logger", "log", "api", "http", "url", "node", "array", "string"}
PUBLIC_DOMAINS = {
    "github.com", "github.io", "githubusercontent.com", "gitlab.com", "bitbucket.org", "npmjs.com", "npmjs.org",
    "yarnpkg.com", "pypi.org", "python.org", "nodejs.org", "google.com", "googleapis.com", "gstatic.com",
    "stackoverflow.com", "stackexchange.com", "mozilla.org", "w3.org", "schema.org", "json-schema.org",
    "wikipedia.org", "youtube.com", "anthropic.com", "claude.ai", "claude.com", "openai.com", "microsoft.com",
    "apple.com", "docker.com", "docker.io", "vercel.com", "netlify.com", "cloudflare.com", "example.com",
    "example.org", "example.net", "shields.io", "readthedocs.io", "readthedocs.org", "medium.com", "dev.to",
    "react.dev", "reactjs.org", "nextjs.org", "vuejs.org", "angular.io", "svelte.dev", "tailwindcss.com",
    "prisma.io", "expressjs.com", "socket.io", "jsdelivr.net", "unpkg.com", "apache.org", "debian.org",
    "ubuntu.com", "letsencrypt.org", "asp.net", "digitalocean.com", "heroku.com", "render.com", "supabase.com",
    "stripe.com", "twilio.com", "sentry.io", "x.com", "twitter.com", "linkedin.com", "facebook.com",
    "instagram.com", "whatsapp.com", "aws.amazon.com", "amazon.com", "azure.com", "postgresql.org",
    "mysql.com", "mongodb.com", "redis.io", "nginx.org", "nginx.com", "kubernetes.io", "golang.org", "go.dev",
    "rust-lang.org", "php.net", "ruby-lang.org", "java.com", "oracle.com", "jetbrains.com", "figma.com",
}


EXACT_ONLY_PUBLIC = {"example.com", "example.org", "example.net"}


def is_public_domain(host):
    """Well-known public site? A subdomain counts only if it doesn't look like a server or database
    (db-prod-01.internal.example.net is NOT public), and example.com/org/net count only exactly."""
    h = _host_of(host)
    for d in PUBLIC_DOMAINS:
        if h == d:
            return True
        if h.endswith("." + d):
            if d in EXACT_ONLY_PUBLIC:
                return False
            return classify_host(h) is None
    return False


def domain_like(host, strong=False):
    """Is HOST a real-looking domain name (not a file name or a code expression like req.body)?"""
    h = host.lower().rstrip(".").split(":", 1)[0]
    labels = h.split(".")
    if len(labels) < 2 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", l) for l in labels):
        return False
    tld = labels[-1]
    if not tld.isalpha() or tld in FILE_EXTENSIONS and not strong:
        return False
    if strong:
        return True
    if tld not in COMMON_TLDS:
        return False
    if len(labels) == 2 and (tld in AMBIGUOUS_TLDS or labels[0] in CODE_WORDS):
        return False
    return True


HOST_KINDS = ("SERVER_IP", "PRIVATE_IP", "DB_HOST", "RDS_ENDPOINT", "SERVER_HOST", "ENDPOINT", "DOMAIN")


def load_watchlist(root):
    p = os.path.join(vault_dir(root), "guard-watch.txt")
    try:
        with open(p) as f:
            return [l.strip().lower() for l in f if l.strip() and not l.startswith("#")]
    except OSError:
        return []


TOKENS = [
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("ANTHROPIC_API_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}")),
    ("GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("SLACK_TOKEN", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
]
SECRET_KEY_NAMES = re.compile(
    r"(PASS|PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL|"
    r"DSN|DATABASE_URL|DB_URL|CONNECTION_STRING|DB_HOST|DB_USER|HOST|SERVER_IP|IP_ADDRESS|ENDPOINT)",
    re.I,
)
KV_LINE = re.compile(r"(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[=:]\s*(.+?)\s*$")
KV_INLINE = re.compile(r"(?:^|(?<=[\s,;(]))([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s,;)]+)")
HARMLESS_VALUES = {"", "true", "false", "null", "none", "localhost", "127.0.0.1", "0.0.0.0",
                   "changeme", "xxx", "your_value_here", "example"}


PLAIN_WORDS = {"development", "production", "staging", "test", "debug", "info", "warn", "error",
               "dev", "prod", "yes", "no", "on", "off", "utf8", "utf-8", "http", "https"}


def _clean_value(v):
    v = v.strip().strip(",;")
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"`":
        v = v[1:-1]
    return v


def _is_placeholder(v):
    return bool(PLACEHOLDER_RE.fullmatch(v) or re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", v)
                or re.fullmatch(r"<[^>]+>", v) or re.fullmatch(r"x+|\*+", v, re.I))


def _is_plain_setting(v):
    """Non-secret config values (ports, flags, modes) stay in the template as-is."""
    return (v.lower() in HARMLESS_VALUES or v.lower() in PLAIN_WORDS
            or bool(re.fullmatch(r"\d{1,5}", v)))


def detect(text, vault=None, allow=frozenset(), watch=(), protect=None):
    """Return a list of (suggested_name, value) for secrets found in text.

    PROTECT switches categories on/off (see DEFAULT_PROTECT); ALLOW is the guard-allow.txt set
    (exact values, domains incl. subdomains, URLs, IPs, CIDR ranges); WATCH lists domains that are
    always treated as secrets."""
    p = dict(DEFAULT_PROTECT)
    p.update(protect or {})
    found = []
    seen = set()

    def watched(v):
        h = _host_of(v)
        return bool(watch) and any(w in h for w in watch)

    def add(name, value, hostish=False):
        value = _clean_value(value)
        if (not value or value in seen or value.lower() in HARMLESS_VALUES
                or _is_placeholder(value) or is_allowed(value, allow)):
            return
        if hostish and not p.get("public_domains") and is_public_domain(value) and not watched(value):
            return
        seen.add(value)
        found.append((name, value))

    for name, value in (vault or {}).items():
        if len(value) >= 4 and value in text:
            add(name, value)
    if p["secrets"]:
        for m in TOKENS[-1:][0][1].finditer(text):  # private keys first: they contain other matches
            add("PRIVATE_KEY", m.group(0))
        for m in CRED_URI.finditer(text):
            uri = m.group(0)
            scheme = uri.split("://", 1)[0].lower()
            add("DATABASE_URL" if scheme.startswith(("postgres", "mysql", "mongodb", "redis", "mssql",
                                                     "sqlserver", "amqp")) else "SECRET_URL", uri)
        for rx in (KV_LINE, KV_INLINE):
            for m in rx.finditer(text):
                key, value = m.group(1), m.group(2)
                if SECRET_KEY_NAMES.search(key):
                    add(key.upper(), value, hostish=True)
        for name, rx in TOKENS[:-1]:
            for m in rx.finditer(text):
                add(name, m.group(0))
    if p["rds"]:
        for m in DB_HOST.finditer(text):
            v = m.group(0)
            add("RDS_ENDPOINT" if ".rds.amazonaws.com" in v.lower() else "DB_HOST", v)
    for m in CONTEXT_HOST.finditer(text):
        host = m.group(1)
        last = host.rsplit(".", 1)[-1].lower()
        if (last.isalpha() and len(last) >= 2 and last not in FILE_EXTENSIONS
                and not re.fullmatch(r"\d+(\.\d+)+", host)):
            is_db = bool(re.search(r"(?i)\b(db|database|rds|redis|mongo|mysql|postgres)", m.group(0)))
            if (p["rds"] if is_db else p["endpoints"]) or watched(host):
                name = ("RDS_ENDPOINT" if ".rds.amazonaws.com" in host.lower() else "DB_HOST") if is_db else "SERVER_HOST"
                add(name, m.group(0)[m.start(1) - m.start():], hostish=True)
    for m in URL_HOST.finditer(text):
        host, port = m.group(1), m.group(2)
        if re.fullmatch(r"[\d.]+", host):
            continue  # IPs are handled below
        kind = classify_host(host, port)
        value = host + (":" + port if port else "")
        if kind == "DB_HOST" and p["rds"]:
            add("RDS_ENDPOINT" if ".rds.amazonaws.com" in host.lower() else "DB_HOST", value, hostish=True)
        elif p["endpoints"] or watched(host):
            add("ENDPOINT", value, hostish=True)
    for m in SSH_HOST.finditer(text):
        if p["endpoints"] or watched(m.group(1)):
            add("SERVER_HOST", m.group(1), hostish=True)
    for m in HOSTNAME.finditer(text):
        host, port = m.group(1), m.group(2)
        kind = classify_host(host, port)
        if watched(host):
            add(kind or "SERVER_HOST", m.group(0), hostish=True)
        elif kind == "DB_HOST":
            if p["rds"]:
                add("RDS_ENDPOINT" if ".rds.amazonaws.com" in host.lower() else "DB_HOST", m.group(0), hostish=True)
        elif kind == "SERVER_HOST":
            if p["endpoints"]:
                add("SERVER_HOST", m.group(0), hostish=True)
        elif p["domains"] and domain_like(host):
            add("DOMAIN", m.group(0), hostish=True)
    for m in IPV4.finditer(text):
        ip = m.group(1)
        if re.match(r"^(127\.|0\.|255\.|169\.254\.)", ip):
            continue
        if PRIVATE_IP.match(ip):
            if p["private_ips"]:
                add("PRIVATE_IP", ip)
        elif p["ips"]:
            add("SERVER_IP", ip)
    # Drop values that only ever appear inside a longer finding (an IP inside a URL, etc.).
    keep = []
    for n, v in found:
        rest = text
        for _, o in sorted(found, key=lambda f: -len(f[1])):
            if o != v and v in o:
                rest = rest.replace(o, " ")
        if v in rest or v not in text:
            keep.append((n, v))
    return keep


def store_findings(root, findings):
    """Save findings in the vault, reusing names for known values. Returns [(name, is_new)]."""
    vault = load_vault(root)
    by_value = {v: k for k, v in vault.items()}
    out = []
    for name, value in findings:
        if value in by_value:
            out.append((by_value[value], False))
            continue
        base = re.sub(r"[^A-Z0-9_]", "_", name.upper()) or "SECRET"
        if not base[0].isalpha():
            base = "S_" + base
        final, i = base, 2
        while final in vault:
            final = "%s_%d" % (base, i)
            i += 1
        vault[final] = value
        by_value[value] = final
        out.append((final, True))
    save_vault(root, vault)
    return out


# ---------------------------------------------------------------- protected files

SAFE_ENV_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")


def is_protected_path(path):
    base = os.path.basename(path.rstrip("/"))
    norm = path.replace("\\", "/")
    if norm.endswith("/" + VAULT_DIR + "/" + VAULT_FILE) or norm == VAULT_DIR + "/" + VAULT_FILE:
        return True
    if fnmatch.fnmatch(base, "*.revealed.*") or base.endswith(".revealed"):
        return True
    if re.fullmatch(r"\.env(\..+)?", base) and not base.endswith(SAFE_ENV_SUFFIXES):
        return True
    if base in ("id_rsa", "id_ed25519", "id_ecdsa") or base.endswith((".pem", ".key", ".p12", ".pfx")):
        return True
    return False


BASH_PROTECTED = re.compile(
    r"(?:^|[\s/'\"=<>|;&(])(?:\.env(?:\.(?!example|sample|template|dist|defaults)[\w.-]+)?|"
    r"vault\.json|[\w.-]+\.revealed(?:\.[\w]+)?|id_rsa|id_ed25519|[\w.-]+\.pem)(?=$|[\s'\";|&)<>])"
)
BASH_ENV_DUMP = re.compile(r"(?:^|[;&|]\s*)(?:printenv|env)\s*(?:$|[;&|>])")


# ---------------------------------------------------------------- hooks


def _emit(obj):
    sys.stdout.write(json.dumps(obj))
    sys.stdout.flush()


MODES = ("ask", "auto", "manual", "off")
TAG_MODES = {
    "#guard-off-project": "off",
    "#guard-disable": "off",
    "#guard-enable": "on",
    "#guard-on": "ask",
    "#guard-ask": "ask",
    "#guard-auto": "auto",
    "#guard-manual": "manual",
}


def get_mode(root):
    cfg = load_config(root)
    mode = cfg.get("mode")
    if mode in MODES:
        return mode
    return "off" if cfg.get("guard") is False else "ask"


def set_mode(root, mode):
    """Set the guard mode. "on" restores the mode used before the guard was switched off."""
    d = ensure_vault_dir(root)
    cfg = load_config(root)
    if mode == "on":
        mode = cfg.get("mode_before_off") if cfg.get("mode_before_off") in ("ask", "auto", "manual") else "ask"
    elif mode == "off" and cfg.get("mode") in ("ask", "auto", "manual"):
        cfg["mode_before_off"] = cfg["mode"]
    cfg["mode"] = mode
    cfg["guard"] = mode != "off"
    with open(os.path.join(d, CONFIG_FILE), "w") as f:
        json.dump(cfg, f, indent=2)


def rewrite_with_placeholders(text, pairs):
    for name, value in sorted(pairs, key=lambda nv: -len(nv[1])):
        text = text.replace(value, "{{%s}}" % name)
    return text


def copy_to_clipboard(text):
    candidates = []
    if sys.platform == "darwin":
        candidates = [["pbcopy"]]
    elif os.name == "nt":
        candidates = [["clip"]]
    else:
        candidates = [["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]]
    for cmd in candidates:
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text.encode("utf-8"), timeout=5, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
            except (OSError, subprocess.SubprocessError):
                continue
    return False


VERSION = "1.5.0"
GUARD_LOG = "guard.log"
TERMINAL_APPS = {  # TERM_PROGRAM value -> macOS process names
    "Apple_Terminal": ["Terminal"], "iTerm.app": ["iTerm2", "iTerm"], "vscode": ["Code", "Cursor", "Windsurf"],
    "WarpTerminal": ["Warp", "stable"], "ghostty": ["Ghostty", "ghostty"], "WezTerm": ["WezTerm", "wezterm-gui"],
    "Hyper": ["Hyper"], "Tabby": ["Tabby"], "zed": ["Zed"],
}
ALL_TERMINALS = sorted({n for names in TERMINAL_APPS.values() for n in names} |
                       {"Alacritty", "alacritty", "kitty", "Rio", "Wave", "JetBrains Toolbox", "PyCharm",
                        "IntelliJ IDEA", "WebStorm", "Claude"})


def guard_log(root, event, **fields):
    """Append one line to .gatekeeper/guard.log (never contains secret values)."""
    try:
        import time
        d = vault_dir(root)
        if not os.path.isdir(d):
            return
        p = os.path.join(d, GUARD_LOG)
        line = json.dumps(dict({"t": time.strftime("%Y-%m-%d %H:%M:%S"), "event": event}, **fields))
        lines = []
        if os.path.exists(p):
            with open(p) as f:
                lines = f.read().splitlines()[-199:]
        lines.append(line)
        with open(p, "w") as f:
            f.write("\n".join(lines) + "\n")
    except OSError:
        pass


def frontmost_app():
    """Name of the app in front (macOS), read without any special permission."""
    if sys.platform != "darwin" or not shutil.which("lsappinfo"):
        return None
    try:
        asn = subprocess.run(["lsappinfo", "front"], capture_output=True, timeout=3).stdout.decode().strip()
        if not asn:
            return None
        out = subprocess.run(["lsappinfo", "info", "-only", "name", asn], capture_output=True,
                             timeout=3).stdout.decode()
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r'"(?:LSDisplayName|name|CFBundleName)"\s*=\s*"([^"]+)"', out)
    return m.group(1) if m else None


def target_apps(front_app):
    """Apps the auto-send may type into: the app in front when the message was sent, else the terminal."""
    names = []
    if front_app:
        names.append(front_app)
    names += TERMINAL_APPS.get(os.environ.get("TERM_PROGRAM", ""), [])
    if not names:
        names = ALL_TERMINALS
    return sorted(set(names))


AUTOSEND_STAMP = ".autosend"
AUTOSEND_REASONS = {
    "not_mac": "auto-send only works on macOS",
    "no_osascript": "osascript isn't available",
    "config_off": "auto_send is false in .gatekeeper/config.json",
    "recent": "it already auto-sent in the last 20 seconds (loop protection)",
    "spawn_failed": "the background helper couldn't start",
}


def schedule_autosend(root, front_app):
    """Paste the clipboard and press Enter in the same terminal, right after this hook returns.

    macOS only. Returns (True, None) or (False, reason_code).
    """
    if sys.platform != "darwin":
        return False, "not_mac"
    if not shutil.which("osascript"):
        return False, "no_osascript"
    if load_config(root).get("auto_send") is False or os.environ.get("GATEKEEPER_NO_AUTOSEND"):
        return False, "config_off"
    import time
    stamp = os.path.join(vault_dir(root), AUTOSEND_STAMP)
    try:  # never auto-send twice within 20 s: stops any chance of a loop
        if os.path.exists(stamp) and time.time() - os.path.getmtime(stamp) < 20:
            return False, "recent"
        with open(stamp, "w") as f:
            f.write(str(time.time()))
    except OSError:
        pass
    try:
        subprocess.Popen([sys.executable, os.path.abspath(__file__), "_autosend", root,
                          json.dumps(target_apps(front_app))],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, close_fds=True)
        return True, None
    except OSError:
        return False, "spawn_failed"


def _applescript_list(names):
    return "{" + ", ".join('"%s"' % n.replace('"', "") for n in names) + "}"


# Apps whose message box is a normal text field (not a terminal line): clear it with Cmd+A, Delete.
GUI_INPUT_APPS = ["Claude"]


def _autosend_script(apps):
    """AppleScript that waits for one of APPS to be in front, then replaces its input with the clipboard
    and presses Enter. Terminals: Ctrl+U clears the line. The Claude desktop app: Cmd+A, Delete."""
    return (
        'set targets to %s\n'
        'set guiApps to %s\n'
        'repeat 24 times\n'
        '  tell application "System Events" to set f to name of first application process whose frontmost is true\n'
        '  if targets contains f then\n'
        '    tell application "System Events"\n'
        '      if guiApps contains f then\n'
        '        keystroke "a" using command down\n'
        '        delay 0.1\n'
        '        key code 51\n'
        '      else\n'
        '        keystroke "u" using control down\n'
        '      end if\n'
        '      delay 0.1\n'
        '      keystroke "v" using command down\n'
        '      delay 0.3\n'
        '      key code 36\n'
        '    end tell\n'
        '    return "sent:" & f\n'
        '  end if\n'
        '  delay 0.25\n'
        'end repeat\n'
        'return "skipped:" & f' % (_applescript_list(apps), _applescript_list(GUI_INPUT_APPS)))


def _autosend(root, apps_json):
    import time
    try:
        apps = json.loads(apps_json)
    except ValueError:
        apps = ALL_TERMINALS
    # Let Claude Code show the block message, the pop-up close and the input box reset.
    time.sleep(1.2)
    try:
        r = subprocess.run(["osascript", "-e", _autosend_script(apps)], capture_output=True, timeout=20)
        out = r.stdout.decode().strip()
        err = r.stderr.decode().strip()
    except (OSError, subprocess.SubprocessError) as e:
        out, err = "", str(e)
    if out.startswith("sent:"):
        guard_log(root, "autosend_sent", app=out[5:])
    elif out.startswith("skipped:"):
        guard_log(root, "autosend_skipped", reason="the app in front was %s, not %s"
                  % (out[8:], " / ".join(apps)))
    else:
        app = next((a for a in apps if a in GUI_INPUT_APPS), None) or (apps[0] if apps else "your terminal")
        if ("1002" in err or "assistive" in err.lower() or "not allowed" in err.lower()
                or "-1719" in err or "-25211" in err or "-1743" in err):
            hint = ("macOS hasn't allowed %s to send keystrokes. Open System Settings > Privacy & Security > "
                    "Accessibility and switch on %s (add it with + if it isn't listed), and under Automation "
                    "allow it to control System Events. Then restart %s." % (app, app, app))
        else:
            hint = err[:200] or "unknown error"
        guard_log(root, "autosend_failed", reason=hint)
    return 0


def last_autosend_problem(root):
    """Why the most recent auto-send didn't work, or None if it worked (or never ran)."""
    p = os.path.join(vault_dir(root), GUARD_LOG)
    try:
        with open(p) as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    for line in reversed(lines):
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("event") == "autosend_sent":
            return None
        if ev.get("event") in ("autosend_failed", "autosend_skipped"):
            return ev.get("reason") or "unknown"
    return None


def cmd_doctor(root):
    print("Gatekeeper %s" % VERSION)
    print("  project root     : %s" % root)
    print("  vault folder     : %s" % ("ok" if os.path.isdir(vault_dir(root)) else "missing (run init)"))
    print("  python           : %s" % sys.executable)
    print("  platform         : %s" % sys.platform)
    print("  mode             : %s" % get_mode(root))
    print("  auto_send        : %s" % (load_config(root).get("auto_send") is not False))
    print("  stored secrets   : %d" % len(load_vault(root)))
    p = get_protect(root)
    print("  protecting       : %s" % (", ".join(k for k in PROTECT_KEYS if p[k]) or "(nothing)"))
    print("  allowed values   : %d" % len(load_allowlist(root)))
    m = load_models(root)
    print("  model routing    : %s" % (models_line(m) if m else "not set up (Claude asks once)"))
    print("  pop-up available : %s" % _gui_available())
    print("  TERM_PROGRAM     : %s" % (os.environ.get("TERM_PROGRAM") or "(not set)"))
    print("  front app now    : %s" % (frontmost_app() or "(unknown)"))
    print("  auto-send targets: %s" % ", ".join(target_apps(frontmost_app())))
    clip = next((c for c in ("pbcopy", "wl-copy", "xclip", "xsel", "clip") if shutil.which(c)), None)
    print("  clipboard tool   : %s" % (clip or "none found"))
    if sys.platform == "darwin" and shutil.which("osascript"):
        r = subprocess.run(["osascript", "-e", 'tell application "System Events" to get name of first '
                            'application process whose frontmost is true'], capture_output=True, timeout=10)
        ok = r.returncode == 0
        print("  System Events    : %s" % ("ok" if ok else "blocked: " + r.stderr.decode().strip()[:160]))
        if not ok:
            print("    -> allow the app you run Claude Code in (Terminal, iTerm, VS Code or the Claude desktop "
                  "app) in System Settings > Privacy & Security > Automation (System Events) and > "
                  "Accessibility, then restart that app.")
    p = os.path.join(vault_dir(root), GUARD_LOG)
    if os.path.exists(p):
        print("  last guard events:")
        with open(p) as f:
            for line in f.read().splitlines()[-8:]:
                print("    " + line)
    return 0


CHOICES = [
    ("auto_always", "Use placeholders and send automatically (remember my choice)"),
    ("auto", "Use placeholders and send automatically (this time only)"),
    ("once", "Send with real values (this message only, for testing)"),
    ("off", "Turn guard off for this project (testing)"),
    ("manual", "I'll rewrite it myself with the placeholders"),
]


def _gui_available():
    if os.environ.get("GATEKEEPER_NO_DIALOG") or os.environ.get("SSH_CONNECTION") or os.environ.get("CI"):
        return False
    if sys.platform == "darwin":
        return bool(shutil.which("osascript"))
    if os.name != "nt" and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return bool(shutil.which("zenity"))
    return False


def ask_choice(summary):
    """Show a native picker. Returns a CHOICES key, "manual" on cancel, or None if no dialog is possible."""
    forced = os.environ.get("GATEKEEPER_TEST_CHOICE")  # for automated tests only
    if forced:
        return forced
    if not _gui_available():
        return None
    labels = [label for _, label in CHOICES]
    text = "Your message contains credentials:\n" + summary + "\nWhat should happen?"
    try:
        if sys.platform == "darwin":
            def q(x):
                return '"' + x.replace("\\", "\\\\").replace('"', '\\"') + '"'
            script = ("choose from list {%s} with title %s with prompt %s default items {%s} "
                      "OK button name \"Continue\" cancel button name \"Cancel\""
                      % (", ".join(q(l) for l in labels), q("Gatekeeper - secrets guard"),
                         q(text), q(labels[0])))
            out = subprocess.run(["osascript", "-e", script], capture_output=True, timeout=110)
        else:
            cmd = ["zenity", "--list", "--title=Gatekeeper - secrets guard", "--text=" + text,
                   "--column=Action", "--width=560", "--height=330"] + labels
            out = subprocess.run(cmd, capture_output=True, timeout=110)
    except (OSError, subprocess.SubprocessError):
        return None
    picked = out.stdout.decode("utf-8", errors="replace").strip()
    for key, label in CHOICES:
        if picked == label:
            return key
    if sys.platform == "darwin":
        # osascript prints "false" with exit 0 on Cancel; a non-zero exit means the dialog failed.
        if out.returncode != 0:
            return None
    elif out.returncode not in (0, 1):
        return None  # zenity: 1 = cancelled, anything else = could not show
    return "manual"  # cancelled or closed


def _autosend_note(root):
    problem = last_autosend_problem(root)
    return ("\n\nLast time, auto-send didn't work: %s\nRun `python3 .gatekeeper/vault.py doctor` to check."
            % problem) if problem else ""


def _tag_admin(root, what, args):
    if what == "allow":
        if not args:
            return "Usage: #guard-allow VALUE [VALUE ...]  (a domain, *.domain, URL, IP or IP range like 10.0.0.0/8)"
        added = add_allow(root, args)
        msg = ("Gatekeeper will let these through in this project (saved in .gatekeeper/guard-allow.txt):\n  "
               + "\n  ".join(args) + ("" if added else "\n(they were already allowed)"))
        left = still_in_vault(root, args)
        if left:
            msg += ("\nThey're still stored in the vault as %s, so command output keeps masking them. To stop "
                    "that, run in your terminal: python3 .gatekeeper/vault.py remove NAME"
                    % ", ".join("{{%s}}" % n for n in left))
        return msg + "\nNow send your message again."
    if what == "unallow":
        if not args:
            return "Usage: #guard-unallow VALUE [VALUE ...]"
        removed = remove_allow(root, args)
        return ("Gatekeeper will guard these again: " + ", ".join(removed)) if removed else \
            "None of those were in the allow list."
    # protect
    if len(args) == 2 and args[0].lower() in PROTECT_KEYS and args[1].lower() in ("on", "off"):
        set_protect(root, args[0].lower(), args[1].lower() == "on")
    elif args:
        return ("Usage: #guard-protect CATEGORY on|off   categories: " + ", ".join(PROTECT_KEYS))
    return "Gatekeeper protects in this project:\n" + _protect_table(root)


def _protect_table(root):
    p = get_protect(root)
    return "\n".join("  %-15s %-3s  %s" % (k, "on" if p[k] else "off", PROTECT_HELP[k]) for k in PROTECT_KEYS)


# ---------------------------------------------------------------- reveal Claude's output

LAST_REPLY = "last-reply.revealed.md"
FENCED = re.compile(r"```[^\n]*\n(.*?)```", re.S)
INLINE_CODE = re.compile(r"`([^`\n]+)`")


def last_assistant_text(transcript_path):
    """Text of Claude's latest reply (everything Claude wrote since the user's last message)."""
    if not transcript_path or not os.path.exists(transcript_path):
        return ""
    parts = []
    try:
        with open(transcript_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if obj.get("isSidechain"):
                    continue
                msg = obj.get("message") or {}
                content = msg.get("content")
                if obj.get("type") == "user" and not obj.get("isMeta"):
                    is_tool_result = isinstance(content, list) and any(
                        isinstance(c, dict) and c.get("type") == "tool_result" for c in content)
                    if not is_tool_result:
                        parts = []
                elif obj.get("type") == "assistant":
                    if isinstance(content, str):
                        parts.append(content)
                    elif isinstance(content, list):
                        parts.extend(c.get("text", "") for c in content
                                     if isinstance(c, dict) and c.get("type") == "text" and c.get("text"))
    except OSError:
        return ""
    return "\n\n".join(p for p in parts if p.strip())


def _uses_vault(text, vault):
    return any(n in vault for n in PLACEHOLDER_RE.findall(text or ""))


def revealed_commands(text, vault):
    """Code blocks (or inline code) from TEXT that use vault placeholders, with real values filled in."""
    blocks = [b.rstrip("\n") for b in FENCED.findall(text) if _uses_vault(b, vault)]
    if not blocks:
        blocks = [c for c in INLINE_CODE.findall(FENCED.sub("", text)) if _uses_vault(c, vault)]
    return [substitute(b, vault)[0] for b in blocks]


def write_last_reply(root, revealed):
    d = ensure_vault_dir(root)
    p = os.path.join(d, LAST_REPLY)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(revealed + "\n")
    return p


def hook_stop():
    """After each Claude reply that uses placeholders: keep a copy with real values for the user, and
    (only if the user turned it on with `vault.py autoreveal on`) copy its commands to the clipboard."""
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    root = project_root(data.get("cwd"))
    if get_mode(root) == "off":
        return 0
    vault = load_vault(root)
    if not vault:
        return 0
    text = data.get("last_assistant_message") or last_assistant_text(data.get("transcript_path"))
    if not _uses_vault(text, vault):
        return 0
    write_last_reply(root, substitute(text, vault)[0])
    if load_config(root).get("auto_reveal") is not True:
        return 0
    cmds = revealed_commands(text, vault)
    if cmds and copy_to_clipboard("\n\n".join(cmds)):
        guard_log(root, "revealed", commands=len(cmds))
        _emit({"systemMessage": "Gatekeeper: %d command%s from this reply copied to your clipboard with the "
                                "real values." % (len(cmds), "" if len(cmds) == 1 else "s")})
    return 0


def hook_display():
    """MessageDisplay: show the user Claude's text with real values instead of placeholders.

    Display only: Claude Code keeps the original text in the transcript and in what Claude sees."""
    raw = sys.stdin.read()
    if "{{" not in raw:
        return 0  # fast path: nothing to fill in, Claude Code shows the text unchanged
    try:
        data = json.loads(raw)
    except ValueError:
        return 0
    delta = data.get("delta")
    if not isinstance(delta, str) or "{{" not in delta:
        return 0
    root = project_root(data.get("cwd"))
    if get_mode(root) == "off" or load_config(root).get("show_real_values") is False:
        return 0
    shown, _ = substitute(delta, load_vault(root))
    if shown != delta:
        _emit({"hookSpecificOutput": {"hookEventName": "MessageDisplay", "displayContent": shown}})
    return 0


def _reveal_last(root, transcript_path):
    vault = load_vault(root)
    text = last_assistant_text(transcript_path)
    if not text:
        return "Gatekeeper: there's no reply from Claude to reveal yet."
    if not _uses_vault(text, vault):
        return "Gatekeeper: Claude's last reply doesn't use any vault placeholders, so there is nothing to reveal."
    full = substitute(text, vault)[0]
    write_last_reply(root, full)
    cmds = revealed_commands(text, vault)
    copied = copy_to_clipboard("\n\n".join(cmds) if cmds else full)
    head = ("Claude's last reply with real values (shown only to you; this message was NOT sent to Claude). "
            + ("%s copied to your clipboard.\n" % ("The commands are" if cmds else "It is") if copied else "\n"))
    if cmds:
        head += "\nCommands:\n\n" + "\n\n".join("    " + c.replace("\n", "\n    ") for c in cmds) + "\n"
    return head + "\nFull reply:\n\n" + full


def hook_prompt():
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    prompt = data.get("prompt") or ""
    root = project_root(data.get("cwd"))
    stripped = prompt.lstrip()
    front_app = frontmost_app()

    # Show Claude's last reply with real values: the tag never reaches Claude.
    if re.match(r"#guard-reveal\b", stripped, re.I):
        _emit({"decision": "block", "reason": _reveal_last(root, data.get("transcript_path")),
               "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True}})
        return 0

    # Allow-list / protect tags: the message is used up by the tag and never reaches Claude.
    m = re.match(r"#guard-(allow|unallow|protect)\b(.*)", stripped, re.S | re.I)
    if m:
        what, args = m.group(1).lower(), [a for a in re.split(r"[\s,]+", m.group(2).strip()) if a]
        _emit({"decision": "block", "reason": _tag_admin(root, what, args),
               "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True}})
        return 0

    # Mode-switch tags at the start of a message, for example "#guard-auto".
    for tag, mode in sorted(TAG_MODES.items(), key=lambda kv: -len(kv[0])):
        if stripped.startswith(tag):
            set_mode(root, mode)
            mode = get_mode(root)
            stripped = stripped[len(tag):].lstrip()
            if mode == "off" or not stripped:
                note = {"off": "Gatekeeper is OFF for this project: messages, files and commands are not checked. "
                               "Turn it back on with /gatekeeper:enable or #guard-on.",
                        "ask": "Secrets guard is ON (asks each time).",
                        "auto": "Secrets guard is ON (auto placeholders).",
                        "manual": "Secrets guard is ON (manual placeholders)."}[mode]
                if not stripped:
                    _emit({"decision": "block", "reason": note,
                           "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True}})
                else:
                    _emit({"systemMessage": note})
                return 0
            prompt = stripped
            break

    mode = get_mode(root)
    if mode == "off":
        if detect(prompt, load_vault(root), load_allowlist(root), load_watchlist(root), get_protect(root)):
            _emit({"systemMessage": "Secrets guard is OFF: this message reached Claude with real credentials. "
                                    "Start a message with #guard-on to turn it back on."})
        return 0
    if stripped.startswith(BYPASS_TAG):
        return 0

    vault = load_vault(root)
    findings = detect(prompt, vault, load_allowlist(root), load_watchlist(root), get_protect(root))
    if findings:
        stored = store_findings(root, findings)
        pairs = [(name, value) for (_, value), (name, _) in zip(findings, stored)]
        rewritten = rewrite_with_placeholders(prompt, pairs)
        lines = []
        for (kind, _), (name, is_new) in zip(findings, stored):
            label = kind.replace("_", " ").lower()
            lines.append("  - %s -> {{%s}}%s" % (label, name, "" if is_new else " (already in vault)"))
        summary = "\n".join(lines)
        hostish = [v for (k, v) in findings if k in HOST_KINDS or k.endswith(("_HOST", "_IP", "ENDPOINT"))]
        if hostish:
            summary += ("\n\nNot secret? Un-gatekeep it for this project by sending a message that starts with:\n"
                        "    #guard-allow " + " ".join(sorted(set(hostish))) + "\n"
                        "(a domain also lets its subdomains through; see the README for more options).")

        action = mode
        if mode == "ask":
            picked = ask_choice(summary)
            guard_log(root, "asked", choice=picked or "no pop-up (used auto)")
            action = picked or "auto"
        if action == "once":
            _emit({"systemMessage": "Secrets guard: sent with real values (this message only)."})
            return 0
        if action == "off":
            set_mode(root, "off")
            _emit({"systemMessage": "Secrets guard is OFF for this project (testing). "
                                    "Start a message with #guard-on to turn it back on."})
            return 0
        if action == "auto_always":
            set_mode(root, "auto")
            action = "auto"

        head = ("Secrets guard: your message was NOT sent to Claude because it contains credentials.\n"
                "They are now saved only on this computer, in .gatekeeper/vault.json:\n" + summary + "\n\n")
        if action == "auto":
            copied = copy_to_clipboard(rewritten)
            clean = not detect(rewritten, load_vault(root), load_allowlist(root), load_watchlist(root), get_protect(root))
            if not copied:
                sending, why = False, "no clipboard tool found"
            elif not clean:
                sending, why = False, "the rewritten message still looks like it has a secret"
            else:
                sending, code = schedule_autosend(root, front_app)
                why = AUTOSEND_REASONS.get(code, code)
            guard_log(root, "blocked", action="auto", autosend=bool(sending), why=why if not sending else None,
                      front_app=front_app, found=[n for n, _ in pairs])
            if sending:
                _emit({
                    "decision": "block",
                    "reason": ("Secrets guard: credentials replaced with placeholders. Sending this instead:\n\n"
                               "    " + rewritten.replace("\n", "\n    ") + "\n\n"
                               "(Saved in .gatekeeper/vault.json:\n" + summary + ")\n"
                               "If it doesn't send by itself in a moment, press Cmd+V and Enter." + _autosend_note(root)),
                    "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True},
                })
                return 0
            body = (("Your message with placeholders is copied to the clipboard. Paste it and press Enter:\n\n"
                     if copied else "Copy this message with placeholders and send it:\n\n")
                    + "    " + rewritten.replace("\n", "\n    ") + "\n\n"
                    + "(Not sent automatically because %s. Run `python3 .gatekeeper/vault.py doctor` for details.)\n\n"
                    % why)
        else:
            guard_log(root, "blocked", action="manual", found=[n for n, _ in pairs])
            body = ("Send your message again using the placeholders above, for example {{%s}}.\n\n"
                    % stored[0][0])
        tail = ("Real API calls still work with placeholders: Claude runs them through vault.py, which swaps "
                "the real values in on your computer.\n"
                "Other options: start a message with #guard-off to send it with real values once, "
                "/gatekeeper:disable to switch the guard off for this project, #guard-auto or #guard-manual to "
                "stop being asked, #guard-on to ask again.")
        _emit({
            "decision": "block",
            "reason": head + body + tail,
            "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True},
        })
        return 0

    used = sorted(set(PLACEHOLDER_RE.findall(prompt)))
    if used:
        known = [n for n in used if n in vault]
        unknown = [n for n in used if n not in vault]
        script = os.path.join(VAULT_DIR, "vault.py")
        ctx = (
            "Secrets guard: the user referred to vault placeholders %s. You never know their real values "
            "and must not ask for them. To use them in a shell command run: python3 %s run -- \"<command with "
            "{{NAME}}>\" (output comes back masked). To write them into a config file, edit a template with "
            "{{NAME}} placeholders and run: python3 %s render TEMPLATE OUT. Never read .gatekeeper/vault.json, .env "
            "files or *.revealed.* files. In code, docs, commits and replies, keep the placeholders as they are."
            % (", ".join("{{%s}}" % n for n in known) or "(none stored yet)", script, script)
        )
        if unknown:
            ctx += (" Not in the vault yet: %s. Ask the user to run `python3 %s set NAME` in their own terminal."
                    % (", ".join(unknown), script))
        _emit({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": ctx}})
    return 0


def _deny(reason):
    _emit({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }})
    return 0


def hook_tool():
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    root = project_root(data.get("cwd"))
    if get_mode(root) == "off":
        return 0
    tool = data.get("tool_name") or ""
    ti = data.get("tool_input") or {}
    advice = ("Secrets guard: this file holds real credentials and is off-limits to the agent. "
              "Use placeholders like {{NAME}} with `python3 .gatekeeper/vault.py run -- \"...\"` or "
              "`python3 .gatekeeper/vault.py render TEMPLATE OUT` instead; to bring an existing .env under "
              "the vault, run `python3 .gatekeeper/vault.py import .env`.")
    if tool in ("Read", "Edit", "Write", "MultiEdit", "NotebookEdit"):
        path = ti.get("file_path") or ti.get("notebook_path") or ""
        if path and is_protected_path(path):
            return _deny(advice)
    elif tool in ("Grep", "Glob"):
        for key in ("path", "glob", "pattern"):
            v = ti.get(key) or ""
            if tool == "Grep" and key == "pattern":
                continue
            if v and is_protected_path(v):
                return _deny(advice)
    elif tool == "Bash":
        cmd = ti.get("command") or ""
        uses_vault = re.search(r"vault\.py\s+(run|render|import|mask|scan|list|init|models|doctor)\b", cmd)
        if uses_vault:
            inner = cmd.split("run", 1)[1] if uses_vault.group(1) == "run" else ""
            if inner and (BASH_PROTECTED.search(inner) or BASH_ENV_DUMP.search(inner)):
                return _deny(advice)
            return 0
        if re.search(r"vault\.py\s+(set|reveal|remove|last)\b", cmd):
            return _deny("Secrets guard: `set`, `reveal`, `last` and `remove` are for the user to run in their own "
                         "terminal. Ask the user to run it.")
        if BASH_PROTECTED.search(cmd) or BASH_ENV_DUMP.search(cmd):
            return _deny(advice)
        vault = load_vault(root)
        if any(len(v) >= 4 and v in cmd for v in vault.values()):
            return _deny("Secrets guard: this command contains a real credential value. Use its {{NAME}} "
                         "placeholder with `python3 .gatekeeper/vault.py run -- \"...\"` instead.")
    return 0


# ---------------------------------------------------------------- model routing

MODEL_KEYS = ("research", "execute", "quick")
ROUTING_MODES = ("auto", "suggest", "off")
DEFAULT_MODELS = {"research": "opus", "execute": "sonnet", "quick": "haiku", "mode": "auto"}
HELPERS = {"research": "gatekeeper:researcher", "execute": "gatekeeper:builder", "quick": "gatekeeper:quick"}


def load_models(root):
    m = load_config(root).get("models")
    return m if isinstance(m, dict) else None


def save_models(root, models):
    d = ensure_vault_dir(root)
    cfg = load_config(root)
    if models is None:
        cfg.pop("models", None)
    else:
        cfg["models"] = models
    with open(os.path.join(d, CONFIG_FILE), "w") as f:
        json.dump(cfg, f, indent=2)


def models_line(m):
    return "research %s · build %s · quick %s (%s)" % (
        m.get("research", "?"), m.get("execute", "?"), m.get("quick", "?"), m.get("mode", "auto"))


def cmd_models(root, rest):
    if not rest:
        m = load_models(root)
        print("Model routing: %s" % (models_line(m) if m else "not set up yet (defaults: %s)"
                                     % models_line(DEFAULT_MODELS)))
        return 0
    if rest[0] == "reset":
        save_models(root, None)
        print("Model routing cleared; Claude will ask again.")
        return 0
    if rest[0] != "set":
        print("Usage: vault.py models [set key=value ... | reset]", file=sys.stderr)
        return 2
    m = dict(load_models(root) or DEFAULT_MODELS)
    for pair in rest[1:]:
        if "=" not in pair:
            print("Expected key=value, got %r" % pair, file=sys.stderr)
            return 2
        k, v = pair.split("=", 1)
        k, v = k.strip().lower(), v.strip().lower()
        if k == "build":
            k = "execute"
        if k == "mode":
            if v not in ROUTING_MODES:
                print("mode must be one of: %s" % ", ".join(ROUTING_MODES), file=sys.stderr)
                return 2
        elif k in MODEL_KEYS:
            if not re.fullmatch(r"[a-z0-9][a-z0-9.\-]*", v):
                print("Invalid model name %r" % v, file=sys.stderr)
                return 2
        else:
            print("Unknown key %r (use research, execute, quick, mode)" % k, file=sys.stderr)
            return 2
        m[k] = v
    save_models(root, m)
    print("Model routing saved: %s" % models_line(m))
    return 0


def _routing_context(root, script):
    m = load_models(root)
    if m is None:
        return ("Model routing is not set up for this project yet, so don't route. Don't ask the model "
                "questions yourself either: the user sets this up by running /gatekeeper. Add one line at the "
                "end of your first reply in this session: \"Tip: run /gatekeeper to choose models for "
                "research, building and quick questions.\" Say it once only. If the user says \"change models\" "
                "or \"set up model routing\", follow the `model-routing` skill, saving with: %s models set ..."
                % script)
    mode = m.get("mode", "auto")
    if mode == "off":
        return "Model routing is off for this project."
    if mode == "suggest":
        return ("Model routing (suggest): research/heavy work suits %s, building suits %s, quick questions "
                "suit %s. Work in this session; for a sizeable task on a poorly matched model, add one line "
                "recommending `/model <name>`. See the `model-routing` skill."
                % (m.get("research"), m.get("execute"), m.get("quick")))
    return ("Model routing (auto): classify every request first. Research/heavy -> %s with model=%s; "
            "build/execute -> %s with model=%s (do tiny edits directly); quick question -> %s with model=%s "
            "(or answer directly if you already know). Split mixed requests (research first, then build). "
            "Say in a few words which helper and model you used. See the `model-routing` skill. Start your "
            "first reply with: `Models: %s. Run /gatekeeper to change.`"
            % (HELPERS["research"], m.get("research"), HELPERS["execute"], m.get("execute"),
               HELPERS["quick"], m.get("quick"), models_line(m)))


def _is_project(root):
    """Only set up real project folders, never the home folder or the filesystem root."""
    r = os.path.realpath(root)
    return r not in (os.path.realpath(os.path.expanduser("~")), os.path.realpath(os.sep))


def hook_session():
    try:
        data = json.load(sys.stdin)
    except ValueError:
        data = {}
    root = project_root(data.get("cwd"))
    d = vault_dir(root)
    me = os.path.abspath(__file__)
    if not os.path.isdir(d) and _is_project(root):
        # Set the project up automatically: nothing to run after installing the plugin.
        import contextlib
        import io
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                cmd_init(root)
        except OSError:
            pass
    if os.path.isdir(d):
        # Keep the project's copy of this script in step with the installed plugin version.
        target = os.path.join(d, "vault.py")
        try:
            if os.path.abspath(target) != me:
                with open(me, "rb") as a:
                    mine = a.read()
                old = open(target, "rb").read() if os.path.exists(target) else b""
                if old != mine:
                    shutil.copyfile(me, target)
                    os.chmod(target, 0o755)
        except OSError:
            pass
        script = "python3 .gatekeeper/vault.py"
    else:
        script = "python3 %s" % shlex.quote(me)
    mode = get_mode(root)
    names = sorted(load_vault(root))
    if mode == "off":
        guard = ("Gatekeeper's secrets guard is OFF for this project (the user switched it off). Still never copy "
                 "a real credential into files, docs or commits. The user can turn it back on with "
                 "/gatekeeper:enable.")
    else:
        guard = (
            "Secrets guard is ON (mode: %s). You only ever see credentials as placeholders like {{SERVER_IP}}. "
            "Stored placeholders: %s. Never ask for or try to learn real values. Run commands that use them "
            "with: %s run -- \"<command with {{NAME}} or $NAME>\" (output comes back masked). Fill config "
            "files with: %s render TEMPLATE OUT. Never read .env, .gatekeeper/vault.json or *.revealed.* "
            "files. Always write placeholders, including in commands for the user to run: Gatekeeper shows the "
            "user your reply with the real values filled in on their screen (you keep seeing placeholders), so "
            "don't ask them to replace placeholders by hand. Details: the `secrets-guard` skill."
            % (mode, ", ".join("{{%s}}" % n for n in names) or "(none yet)", script, script))
        if not os.path.isdir(d):
            guard += " (No .gatekeeper/ folder here: run `%s init` once if you need run/render.)" % script
    ctx = "Gatekeeper plugin is active.\n- " + guard + "\n- " + _routing_context(root, script)
    _emit({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": ctx}})
    return 0


# ---------------------------------------------------------------- CLI


def cmd_init(root):
    d = ensure_vault_dir(root)
    me = os.path.abspath(__file__)
    target = os.path.join(d, "vault.py")
    if os.path.abspath(target) != me:
        shutil.copyfile(me, target)
        os.chmod(target, 0o755)
    cfg = os.path.join(d, CONFIG_FILE)
    if not os.path.exists(cfg):
        with open(cfg, "w") as f:
            json.dump({"guard": True, "mode": "ask"}, f, indent=2)
    watch = os.path.join(d, "guard-watch.txt")
    if not os.path.exists(watch):
        with open(watch, "w") as f:
            f.write("# Any hostname containing one of these (one per line) is always treated as a secret,\n"
                    "# for example your company's internal domain: mycompany.internal\n")
    allow = os.path.join(d, ALLOW_FILE)
    if not os.path.exists(allow):
        with open(allow, "w") as f:
            f.write("# Values listed here (one per line) are never gatekept in this project.\n"
                    "# A domain also covers its subdomains. Examples:\n"
                    "#   yourcompany.com\n#   *.staging.yourapp.in\n#   https://api.public-service.com\n"
                    "#   203.0.113.10\n#   10.0.0.0/8\n")
    if not os.path.exists(os.path.join(d, VAULT_FILE)):
        save_vault(root, {})
    print("Secrets vault ready in %s (vault.json is git-ignored)." % d)
    print("Store a secret from your own terminal:  python3 .gatekeeper/vault.py set SERVER_IP")
    return 0


def cmd_set(root, name):
    if not NAME_RE.match(name):
        print("Name must be UPPER_SNAKE_CASE, e.g. DB_HOST", file=sys.stderr)
        return 2
    if sys.stdin.isatty():
        value = getpass.getpass("Value for %s (hidden): " % name)
    else:
        value = sys.stdin.read().rstrip("\n")
    if not value:
        print("Empty value, nothing saved.", file=sys.stderr)
        return 2
    vault = load_vault(root)
    vault[name] = value
    save_vault(root, vault)
    print("Saved {{%s}}." % name)
    return 0


def cmd_list(root):
    vault = load_vault(root)
    if not vault:
        print("Vault is empty.")
    for name in sorted(vault):
        print("{{%s}}" % name)
    return 0


def cmd_remove(root, name):
    vault = load_vault(root)
    if vault.pop(name, None) is None:
        print("No secret named %s." % name, file=sys.stderr)
        return 1
    save_vault(root, vault)
    print("Removed {{%s}}." % name)
    return 0


def cmd_run(root, argv):
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print('Usage: vault.py run -- "<command>"', file=sys.stderr)
        return 2
    vault = load_vault(root)
    command = " ".join(argv)
    real, missing = substitute(command, vault, quote=True)
    if missing:
        print("Not in vault: %s. Ask the user to run: python3 .gatekeeper/vault.py set NAME"
              % ", ".join(sorted(set(missing))), file=sys.stderr)
        return 2
    env = dict(os.environ)
    env.update(vault)
    proc = subprocess.run(real, shell=True, cwd=os.getcwd(), env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = proc.stdout.decode("utf-8", errors="replace")
    sys.stdout.write(mask(out, vault))
    if out and not out.endswith("\n"):
        sys.stdout.write("\n")
    return proc.returncode


def cmd_render(root, template, out, quiet_name=None):
    vault = load_vault(root)
    with open(template) as f:
        text = f.read()
    filled, missing = substitute(text, vault)
    if missing:
        print("Not in vault: %s" % ", ".join(sorted(set(missing))), file=sys.stderr)
        return 2
    with open(out, "w") as f:
        f.write(filled)
    os.chmod(out, 0o600)
    n = len(PLACEHOLDER_RE.findall(text))
    print("Wrote %s (%d placeholder(s) filled). Contents not shown." % (quiet_name or out, n))
    return 0


def revealed_path(path):
    stem, ext = os.path.splitext(path)
    return "%s.revealed%s" % (stem, ext or ".txt")


def cmd_import(root, path):
    vault = load_vault(root)
    by_value = {v: k for k, v in vault.items()}
    out_lines, names = [], []
    with open(path) as f:
        for line in f:
            m = re.match(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$", line.rstrip("\n"))
            if (not m or not m.group(4).strip() or _is_placeholder(_clean_value(m.group(4)))
                    or _is_plain_setting(_clean_value(m.group(4)))):
                out_lines.append(line.rstrip("\n"))
                continue
            key, value = m.group(2).upper(), _clean_value(m.group(4))
            name = by_value.get(value)
            if not name:
                name, i = key, 2
                while name in vault and vault[name] != value:
                    name = "%s_%d" % (key, i)
                    i += 1
                vault[name] = value
                by_value[value] = name
            names.append(name)
            out_lines.append("%s%s%s{{%s}}" % (m.group(1), m.group(2), m.group(3), name))
    save_vault(root, vault)
    tpl = path + ".template"
    with open(tpl, "w") as f:
        f.write("\n".join(out_lines) + "\n")
    print("Moved %d value(s) into the vault: %s" % (len(names), ", ".join("{{%s}}" % n for n in names)))
    print("Wrote %s with placeholders. Rebuild the real file any time with:" % tpl)
    print("  python3 .gatekeeper/vault.py render %s %s" % (tpl, path))
    return 0


def cmd_mask(root, path):
    vault = load_vault(root)
    with open(path) as f:
        text = f.read()
    masked = mask(text, vault)
    if masked != text:
        with open(path, "w") as f:
            f.write(masked)
        print("Masked real values in %s." % path)
    else:
        print("No vault values found in %s." % path)
    return 0


def cmd_scan(root, path):
    with open(path) as f:
        text = f.read()
    findings = detect(text, load_vault(root), load_allowlist(root), load_watchlist(root), get_protect(root))
    if not findings:
        print("No secrets found in %s." % path)
        return 0
    print("Possible secrets in %s (values hidden):" % path)
    for kind, value in findings:
        print("  - %s (%d chars)" % (kind, len(value)))
    print("Run `python3 .gatekeeper/vault.py import %s` for dotenv files, or move them with `set`." % path)
    return 1


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "hook-session":
        return hook_session()
    if cmd == "hook-prompt":
        return hook_prompt()
    if cmd == "hook-tool":
        return hook_tool()
    if cmd == "hook-stop":
        return hook_stop()
    if cmd == "hook-display":
        return hook_display()
    if cmd == "_autosend" and len(rest) == 2:
        return _autosend(rest[0], rest[1])
    if cmd in ("doctor", "version"):
        return cmd_doctor(project_root()) if cmd == "doctor" else print(VERSION) or 0
    root = project_root()
    if cmd == "init":
        return cmd_init(root)
    if cmd == "mode":
        if rest and rest[0] in MODES:
            set_mode(root, rest[0])
        elif rest:
            print("Mode must be one of: %s" % ", ".join(MODES), file=sys.stderr)
            return 2
        print("Secrets guard mode: %s" % get_mode(root))
        return 0
    if cmd == "models":
        return cmd_models(root, rest)
    if cmd in ("disable", "enable"):
        set_mode(root, "off" if cmd == "disable" else "on")
        if cmd == "disable":
            print("Gatekeeper is OFF for this project: messages, files and commands are not checked.")
            print("Turn it back on with /gatekeeper:enable or: python3 .gatekeeper/vault.py enable")
        else:
            print("Gatekeeper is ON for this project (mode: %s)." % get_mode(root))
        return 0
    if cmd == "last":
        p = os.path.join(vault_dir(root), LAST_REPLY)
        if not os.path.exists(p):
            print("No revealed reply yet. It appears after Claude replies with placeholders.")
            return 1
        with open(p) as f:
            sys.stdout.write(f.read())
        return 0
    if cmd == "autoreveal":
        if rest and rest[0] in ("on", "off"):
            d = ensure_vault_dir(root)
            cfg = load_config(root)
            cfg["auto_reveal"] = rest[0] == "on"
            with open(os.path.join(d, CONFIG_FILE), "w") as f:
                json.dump(cfg, f, indent=2)
        on = load_config(root).get("auto_reveal") is True
        print("Clipboard auto-copy is %s: %s" % ("ON" if on else "OFF", "after each reply that uses "
              "placeholders, its commands are copied to your clipboard with real values." if on else
              "real values are shown in the chat; use #guard-reveal to copy a reply's commands."))
        return 0
    if cmd == "showreal":
        if rest and rest[0] in ("on", "off"):
            d = ensure_vault_dir(root)
            cfg = load_config(root)
            cfg["show_real_values"] = rest[0] == "on"
            with open(os.path.join(d, CONFIG_FILE), "w") as f:
                json.dump(cfg, f, indent=2)
        on = load_config(root).get("show_real_values") is not False
        print("Real values in chat are %s: %s" % ("ON" if on else "OFF", "Claude's replies show real values "
              "on your screen (Claude itself still sees placeholders)." if on else "Claude's replies show "
              "placeholders; use #guard-reveal to see real values."))
        return 0
    if cmd == "status":
        print("Gatekeeper %s for this project (mode: %s)." % ("OFF" if get_mode(root) == "off" else "ON",
                                                             get_mode(root)))
        print(_protect_table(root))
        allow = sorted(load_allowlist(root))
        print("Allowed (never gatekept): %s" % (", ".join(allow) if allow else "(none)"))
        return 0
    if cmd == "allow":
        if not rest:
            for v in sorted(load_allowlist(root)):
                print(v)
            return 0
        if any(PLACEHOLDER_RE.search(v) for v in rest):
            print("Give the real value (domain, URL, IP or range), not a {{PLACEHOLDER}}.", file=sys.stderr)
            return 2
        add_allow(root, rest)
        print("Allowed in this project: %s" % ", ".join(rest))
        left = still_in_vault(root, rest)
        if left:
            print("Still stored as %s; remove with `vault.py remove NAME` to stop masking it in output."
                  % ", ".join("{{%s}}" % n for n in left))
        return 0
    if cmd == "unallow" and rest:
        removed = remove_allow(root, rest)
        print("Guarded again: %s" % (", ".join(removed) or "(nothing matched)"))
        return 0
    if cmd == "protect":
        if len(rest) == 2 and rest[0] in PROTECT_KEYS and rest[1] in ("on", "off"):
            set_protect(root, rest[0], rest[1] == "on")
        elif rest:
            print("Usage: vault.py protect [CATEGORY on|off]  categories: %s" % ", ".join(PROTECT_KEYS),
                  file=sys.stderr)
            return 2
        print(_protect_table(root))
        return 0
    if cmd == "set" and len(rest) == 1:
        return cmd_set(root, rest[0])
    if cmd == "list":
        return cmd_list(root)
    if cmd == "remove" and len(rest) == 1:
        return cmd_remove(root, rest[0])
    if cmd == "run":
        return cmd_run(root, rest)
    if cmd == "render" and len(rest) == 2:
        return cmd_render(root, rest[0], rest[1])
    if cmd == "reveal" and len(rest) == 1:
        out = revealed_path(rest[0])
        rc = cmd_render(root, rest[0], out)
        if rc == 0:
            print("Open %s to see the real values. It is git-ignored and hidden from Claude." % out)
        return rc
    if cmd == "import" and len(rest) == 1:
        return cmd_import(root, rest[0])
    if cmd == "mask" and len(rest) == 1:
        return cmd_mask(root, rest[0])
    if cmd == "scan" and len(rest) == 1:
        return cmd_scan(root, rest[0])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
