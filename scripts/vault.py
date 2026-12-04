#!/usr/bin/env python3
"""Gatekeeper: secrets vault and secrets guard.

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
  python3 .gatekeeper/vault.py run -- '<command using {{NAME}} or $NAME>'  (single quotes)
  python3 .gatekeeper/vault.py render TEMPLATE OUT    fill {{NAME}} placeholders into OUT
  python3 .gatekeeper/vault.py envset KEY VALUE [.env]  set KEY in .env; VALUE may use {{NAME}}
  python3 .gatekeeper/vault.py import FILE            move a dotenv file's values into the
                                               vault and write FILE.template
  python3 .gatekeeper/vault.py mask [--dry-run] PATH...  move hard-coded credentials in files or
                                               folders into the vault, leave {{NAME}} placeholders
  python3 .gatekeeper/vault.py unmask FILE           undo `mask` for FILE (you only)
                                               with placeholders
  python3 .gatekeeper/vault.py scan FILE|DIR          report secrets found in a file or a whole
                                               folder (kinds only, values hidden)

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

Your organisation's rules (RDS, Redis, ALB, IPs, AWS account IDs, internal domains and names):
  python3 .gatekeeper/vault.py rules init [--user]    create gatekeeper.rules (or ~/.gatekeeper/rules.txt)
  python3 .gatekeeper/vault.py rules add KIND PATTERN add one rule     (kinds: domain host rds redis alb
                                                      endpoint ip aws_account name text regex)
  python3 .gatekeeper/vault.py rules check            validate the file(s)
  python3 .gatekeeper/vault.py rules test "TEXT"      see what would be blocked, no side effects
  python3 .gatekeeper/vault.py rules                  show the rules in use

On/off indicator in Claude Code's status line (bottom of the terminal):
  python3 .gatekeeper/vault.py statusline install    add it (keeps any status line you already have)
  python3 .gatekeeper/vault.py statusline            show what it says for this project
  python3 .gatekeeper/vault.py statusline remove     take it out again

Claude Code's own protection for the same files (OS-level backstop):
  python3 .gatekeeper/vault.py harden [--sandbox] [--local] [--dry-run]
                                               add permission deny rules (and the Bash sandbox) to
                                               .claude/settings.json

Un-gatekeeping (or send a message starting with #guard-allow VALUE):
  python3 .gatekeeper/vault.py allow VALUE...         never gatekeep VALUE: a domain (covers its
                                               subdomains), *.domain, URL, IP or CIDR range
  python3 .gatekeeper/vault.py unallow VALUE...       gatekeep it again
  python3 .gatekeeper/vault.py protect [CAT on|off]   switch a whole category: ips, private_ips,
                                               rds, endpoints, domains, secrets, public_domains

Hook entry points (used by the Claude Code plugin):
  vault.py hook-session   SessionStart: guard status for Claude
  vault.py hook-prompt    UserPromptSubmit gatekeeper
  vault.py hook-tool      PreToolUse gatekeeper
  vault.py hook-stop      Stop: keep the reply with real values for the user (and copy commands if on)
  vault.py hook-display   MessageDisplay: show real values on screen (display only)
  vault.py hook-post      PostToolUse: file what a helper call saved, delete its one-time ticket

Claude's helper calls (run, envset, render, import, mask, scan, status, disable, enable) only work with
a one-time ticket that the PreToolUse hook adds; the vault itself (.gatekeeper/vault.enc.json, encrypted
with the key in ~/.gatekeeper/keys/) is opened only by the hooks and by you in your own terminal.
"""
import fnmatch
import glob
import io
import time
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
    if _TICKET is not None:
        return d  # the sandboxed helper writes nothing in .gatekeeper/
    os.makedirs(d, exist_ok=True)
    gi = os.path.join(d, ".gitignore")
    if not os.path.exists(gi):
        with open(gi, "w") as f:
            f.write("# Never commit real secrets\nvault.json\nvault.json.*\nvault.enc.json\nguard.log\n.autosend\n*.revealed.*\n")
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
    wanted = [".gatekeeper/vault.json", ".gatekeeper/vault.enc.json", "*.revealed.*", ".env", ".env.*", "!.env.example", "!.env.template"]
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


class VaultCorrupt(Exception):
    pass


def _read_vault_raw(root):
    """The whole vault file as a dict, or raise VaultCorrupt. Missing file = {}."""
    p = os.path.join(vault_dir(root), VAULT_FILE)
    if not os.path.exists(p):
        return {}
    try:
        with open(p) as f:
            data = json.load(f)
    except ValueError:
        raise VaultCorrupt(p)
    if not isinstance(data, dict):
        raise VaultCorrupt(p)
    return data


def load_vault(root):
    """Real values by name. Empty when the vault can't be read; callers that must fail closed use
    vault_values() instead and handle VaultCorrupt. In the helper with a ticket: only the values that
    command uses."""
    if _TICKET is not None:
        return dict(_TICKET["values"])
    try:
        return vault_values(root)
    except (VaultCorrupt, OSError, KeyError_):
        return {}


# ---------------------------------------------------------------- encrypted vault (vault.enc.json)
# {"version": 2, "salt": <hex>, "kc": <key check>, "names": {NAME: {"h": <keyed hash>, "len": n, "c": <ciphertext>}},
#  "extra": {<hand-written lowercase keys, kept as they were>}}
# h (BLAKE2b keyed with the vault's hash key) lets the hooks check text for stored values without decrypting;
# c (AES-256-CBC via openssl) is decrypted only to use a value. Without openssl the vault stays vault.json.

VAULT_ENC_FILE = "vault.enc.json"


def have_openssl():
    return bool(shutil.which("openssl")) and os.environ.get("GATEKEEPER_NO_OPENSSL") != "1"


def _openssl(args, data, key):
    """Run openssl enc with KEY passed through a pipe (never on the command line, where `ps` shows it)."""
    r, w = os.pipe()
    try:
        os.write(w, key.hex().encode() + b"\n")
        os.close(w)
        w = None
        p = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "1000", "-md", "sha256",
                            "-pass", "fd:%d" % r] + args, input=data, capture_output=True, pass_fds=(r,),
                           timeout=20)
    finally:
        os.close(r)
        if w is not None:
            os.close(w)
    if p.returncode != 0:
        raise VaultCorrupt("openssl failed: %s" % p.stderr.decode(errors="replace").strip()[:200])
    return p.stdout


def encrypt_value(value, key):
    return _openssl(["-salt", "-a", "-A"], value.encode(), key).decode().strip()


def decrypt_value(c, key):
    return _openssl(["-d", "-a", "-A"], (c + "\n").encode(), key).decode()


def value_hash(value, hkey):
    import hashlib
    return hashlib.blake2b(value.encode(), key=hkey, digest_size=32).hexdigest()


def _key_check(ekey):
    import hashlib
    import hmac
    return hmac.new(ekey, b"gatekeeper key check", hashlib.sha256).hexdigest()[:32]


def vault_keys(salt, create=False):
    """(encryption key, hash key) for the vault with SALT, or raise KeyError_ when there is no master key."""
    m = master_key(create=create)
    if m is None:
        raise KeyError_("no master key at %s" % key_file())
    return derive_key(m, "enc", salt), derive_key(m, "hash", salt)


def _enc_path(root):
    return os.path.join(vault_dir(root), VAULT_ENC_FILE)


def _read_vault_enc(root):
    """The encrypted vault as a dict (structure checked), None if there is none, or raise VaultCorrupt."""
    p = _enc_path(root)
    if not os.path.exists(p):
        return None
    try:
        with open(p) as f:
            data = json.load(f)
    except ValueError:
        raise VaultCorrupt(p)
    ok = (isinstance(data, dict) and data.get("version") == 2 and isinstance(data.get("salt"), str)
          and isinstance(data.get("names"), dict) and isinstance(data.get("extra", {}), dict))
    if ok:
        for name, e in data["names"].items():
            if not (NAME_RE.match(name) and isinstance(e, dict) and isinstance(e.get("h"), str)
                    and isinstance(e.get("len"), int) and isinstance(e.get("c"), str)):
                ok = False
                break
    if not ok:
        raise VaultCorrupt(p)
    return data


def _check_key(data, ekey, p):
    if data.get("kc") and data["kc"] != _key_check(ekey):
        raise KeyError_("the master key at %s doesn't open %s (was the key file replaced?)" % (key_file(), p))


def vault_values(root):
    """All real values by name, decrypted and checked against their hashes. Raises VaultCorrupt or KeyError_:
    a vault that can't be opened is never read as empty by code that writes it."""
    if _TICKET is not None:
        return dict(_TICKET["values"])
    migrate_vault(root)
    data = _read_vault_enc(root)
    if data is None:
        raw = _read_vault_raw(root)
        return {k: str(v) for k, v in raw.items() if NAME_RE.match(k)}
    return _decrypt_all(root, data)


def vault_meta(root):
    """(hash key, {name: (hash, length)}) for checking text without decrypting anything. For a plaintext
    vault (no openssl) the hashes are computed here. Raises VaultCorrupt or KeyError_."""
    migrate_vault(root)
    data = _read_vault_enc(root)
    if data is None:
        import hashlib
        vals = {k: str(v) for k, v in _read_vault_raw(root).items() if NAME_RE.match(k)}
        hkey = hashlib.sha256(b"gatekeeper plaintext vault").digest()
        return hkey, {k: (value_hash(v, hkey), len(v)) for k, v in vals.items()}
    if not data["names"]:
        return b"", {}
    ekey, hkey = vault_keys(data["salt"])
    _check_key(data, ekey, _enc_path(root))
    return hkey, {k: (e["h"], e["len"]) for k, e in data["names"].items()}


def vault_names(root):
    """Stored names without opening any value (no key needed)."""
    if _TICKET is not None:
        return sorted(_TICKET["names"])
    try:
        data = _read_vault_enc(root)
        if data is None:
            return sorted(k for k in _read_vault_raw(root) if NAME_RE.match(k))
        return sorted(data["names"])
    except (VaultCorrupt, OSError):
        return []


# ---------------------------------------------------------------- checking text against the vault by hash

HASH_BUDGET = 120_000  # hashes per check (~70 ms); above it the values are decrypted and searched directly
_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")


def decrypt_many(cs, key, workers=16):
    """Decrypt several values with openssl processes running side by side (key through a pipe each)."""
    out, pending = [None] * len(cs), list(enumerate(cs))
    while pending:
        batch, pending = pending[:workers], pending[workers:]
        procs = []
        for i, c in batch:
            r, w = os.pipe()
            os.write(w, key.hex().encode() + b"\n")
            os.close(w)
            p = subprocess.Popen(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "1000", "-md", "sha256",
                                  "-pass", "fd:%d" % r, "-d", "-a", "-A"], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=(r,))
            os.close(r)
            procs.append((i, p, c))
        for i, p, c in procs:
            so, se = p.communicate((c + "\n").encode(), timeout=20)
            if p.returncode != 0:
                raise VaultCorrupt("openssl failed: %s" % se.decode(errors="replace").strip()[:200])
            out[i] = so.decode()
    return out


class VaultIndex:
    """The vault as hooks need it for checking: names, plus a way to find stored values in text by their keyed
    hashes without decrypting anything. Behaves as a read-only collection of names (`n in idx`, len, iter)."""

    def __init__(self, hkey, entries, opener=None):
        self.hkey = hkey
        self.entries = entries          # {name: (hash, length, weak)}
        self.opener = opener            # () -> {name: value}, for texts too big to hash through
        self._by_len = {}
        for n, (h, ln, w) in entries.items():
            self._by_len.setdefault(ln, {})[h] = (n, w)

    def __contains__(self, name):
        return name in self.entries

    def __iter__(self):
        return iter(self.entries)

    def __len__(self):
        return len(self.entries)

    def keys(self):
        return self.entries.keys()

    def _hasher(self):
        import hashlib
        return hashlib.blake2b(key=self.hkey, digest_size=32)

    def find(self, text, min_len=3, words_below=8, include_weak=False):
        """[(name, value)] for stored values in TEXT: values of WORDS_BELOW characters or more anywhere,
        shorter ones (from MIN_LEN) only as whole words. Weak values are skipped unless INCLUDE_WEAK."""
        lens = sorted(ln for ln, hs in self._by_len.items() if ln >= min_len
                      and any(include_weak or not w for _, w in hs.values()))
        if not lens or not text:
            return []
        n = len(text)
        work = sum(n for ln in lens if ln >= words_below) + sum(n // 4 for ln in lens if ln < words_below)
        if work > HASH_BUDGET and self.opener:
            return self._find_plain(text, min_len, words_below, include_weak)
        base = self._hasher()
        found, seen = [], set()
        for ln in lens:
            table = self._by_len[ln]
            word = ln < words_below
            for i in range(0, n - ln + 1):
                if word and ((i and text[i - 1] in _ALNUM) or (i + ln < n and text[i + ln] in _ALNUM)):
                    continue
                part = text[i:i + ln]
                h = base.copy()
                h.update(part.encode())
                hit = table.get(h.hexdigest())
                if hit and (include_weak or not hit[1]) and part not in seen:
                    seen.add(part)
                    found.append((hit[0], part))
        return found

    def _find_plain(self, text, min_len, words_below, include_weak):
        vals = self.opener()
        found = []
        for name, v in vals.items():
            _, ln, w = self.entries.get(name, (None, len(v), False))
            if len(v) < min_len or (w and not include_weak):
                continue
            if len(v) >= words_below:
                if v in text:
                    found.append((name, v))
            elif re.search(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(v), text):
                found.append((name, v))
        return found


def vault_index(root):
    """VaultIndex for the project's vault. Raises VaultCorrupt or KeyError_ when it can't be opened."""
    if _TICKET is not None:
        return ticket_index()
    migrate_vault(root)
    data = _read_vault_enc(root)
    if data is None:
        import hashlib
        vals = {k: str(v) for k, v in _read_vault_raw(root).items() if NAME_RE.match(k)}
        hkey = hashlib.sha256(b"gatekeeper plaintext vault").digest()
        return VaultIndex(hkey, {k: (value_hash(v, hkey), len(v), is_weak_value(v)) for k, v in vals.items()},
                          lambda: vals)
    if not data["names"]:
        return VaultIndex(b"", {})
    ekey, hkey = vault_keys(data["salt"])
    _check_key(data, ekey, _enc_path(root))
    names = data["names"]
    missing = [k for k, e in names.items() if "w" not in e]
    weak = dict(zip(missing, (is_weak_value(v) for v in decrypt_many([names[k]["c"] for k in missing], ekey))))
    entries = {k: (e["h"], e["len"], bool(e["w"]) if "w" in e else weak[k]) for k, e in names.items()}

    def opener():
        order = list(names)
        vals = decrypt_many([names[k]["c"] for k in order], ekey)
        for k, v in zip(order, vals):
            if value_hash(v, hkey) != names[k]["h"]:
                raise VaultCorrupt("%s: the stored value of %s doesn't match its check" % (_enc_path(root), k))
        return dict(zip(order, vals))
    return VaultIndex(hkey, entries, opener)


def _write_enc(root, names, extra, salt, ekey):
    d = ensure_vault_dir(root)
    p = os.path.join(d, VAULT_ENC_FILE)
    doc = {"version": 2, "salt": salt, "kc": _key_check(ekey), "names": names, "extra": extra}
    _atomic_write(p, json.dumps(doc, indent=2, sort_keys=True) + "\n", 0o600)


def _backup_corrupt(p):
    bak = "%s.corrupt-%d" % (p, int(time.time()))
    shutil.copy2(p, bak)
    os.chmod(bak, 0o600)
    return bak


def _decrypt_all(root, data):
    if not data["names"]:
        return {}
    ekey, hkey = vault_keys(data["salt"])
    _check_key(data, ekey, _enc_path(root))
    out = {}
    order = list(data["names"])
    for name, v in zip(order, decrypt_many([data["names"][k]["c"] for k in order], ekey)):
        e = data["names"][name]
        if value_hash(v, hkey) != e["h"]:
            raise VaultCorrupt("%s: the stored value of %s doesn't match its check" % (_enc_path(root), name))
        out[name] = v
    return out


def _store_enc(root, existing, values, extra):
    """Write VALUES (every name) to vault.enc.json, re-encrypting only what changed."""
    import secrets
    if existing is None:
        existing = {"salt": secrets.token_hex(16), "names": {}, "extra": {}}
    p = _enc_path(root)
    if existing["names"] and master_key() is None:
        raise KeyError_("no master key at %s, so %s can't be opened; nothing was saved." % (key_file(), p))
    ekey, hkey = vault_keys(existing["salt"], create=True)
    _check_key(existing, ekey, p)
    names = {}
    for k, v in values.items():
        if not NAME_RE.match(k):
            continue
        v = str(v)
        h = value_hash(v, hkey)
        old = existing["names"].get(k)
        names[k] = dict(old) if old and old["h"] == h else {"h": h, "len": len(v), "c": encrypt_value(v, ekey)}
        names[k]["w"] = is_weak_value(v)
    _write_enc(root, names, extra, existing["salt"], ekey)


def migrate_vault(root):
    """Move a plaintext vault.json into vault.enc.json (needs openssl). Also when vault.enc.json already exists:
    a vault.json written by hand later is merged in (its values win). The old file is kept as
    vault.json.migrated-<time> inside .gatekeeper/ for one release; an empty one is just removed. A corrupt
    vault.json is left alone and raises VaultCorrupt, so callers fail closed."""
    legacy = os.path.join(vault_dir(root), VAULT_FILE)
    if not os.path.exists(legacy) or not have_openssl():
        return False
    raw = _read_vault_raw(root)  # raises VaultCorrupt
    enc = _read_vault_enc(root)  # raises VaultCorrupt
    if raw or enc is None:
        values = _decrypt_all(root, enc) if enc else {}
        values.update({k: str(v) for k, v in raw.items() if NAME_RE.match(k)})
        extra = dict((enc or {}).get("extra") or {})
        extra.update({k: v for k, v in raw.items() if not NAME_RE.match(k)})
        _store_enc(root, enc, values, extra)
    if raw:
        bak = "%s.migrated-%d" % (legacy, int(time.time()))
        os.replace(legacy, bak)
        os.chmod(bak, 0o600)
    else:
        os.remove(legacy)
    return True


def save_vault(root, data):
    """Write the vault: DATA holds every UPPER_CASE name. Keys we don't manage (lowercase ones written by hand)
    are kept, and a vault that can't be parsed or opened is never overwritten: it's kept as <file>.corrupt-<time>
    and saving stops."""
    if _TICKET is not None:  # the helper with a ticket: new names go back through the deposit
        deposit("vault_add", {k: str(v) for k, v in data.items() if NAME_RE.match(k) and k not in _TICKET["index"]})
        return
    d = ensure_vault_dir(root)
    legacy = os.path.join(d, VAULT_FILE)
    try:
        migrate_vault(root)
    except VaultCorrupt:
        try:
            _read_vault_raw(root)
        except VaultCorrupt:
            bak = _backup_corrupt(legacy)
            raise VaultCorrupt("%s is not valid JSON, so nothing was saved. It was backed up to %s. Fix or "
                               "restore it (python3 .gatekeeper/vault.py doctor), then try again." % (legacy, bak))
        if not os.path.exists(_enc_path(root)):
            raise
    p = _enc_path(root)
    if not os.path.exists(p) and not have_openssl():
        return _save_vault_plain(root, data)
    try:
        existing = _read_vault_enc(root)
    except VaultCorrupt:
        bak = _backup_corrupt(p)
        raise VaultCorrupt("%s is damaged, so nothing was saved. It was backed up to %s. Fix or restore it "
                           "(python3 .gatekeeper/vault.py doctor), then try again." % (p, bak))
    if existing and existing["names"]:
        # DATA usually comes from load_vault(), which reads a vault it can't open as empty: saving that would
        # drop every stored name. So the vault on disk must open completely before it's replaced.
        try:
            _decrypt_all(root, existing)
        except VaultCorrupt:
            bak = _backup_corrupt(p)
            raise VaultCorrupt("%s can't be opened (damaged or changed by hand), so nothing was saved. It was "
                               "backed up to %s. Restore it (python3 .gatekeeper/vault.py doctor), then try "
                               "again." % (p, bak))
    extra = dict((existing or {}).get("extra") or {})
    extra.update({k: v for k, v in data.items() if not NAME_RE.match(k)})
    _store_enc(root, existing, data, extra)


def _save_vault_plain(root, data):
    """Without openssl: the 2.5 plaintext vault.json (doctor warns)."""
    d = ensure_vault_dir(root)
    p = os.path.join(d, VAULT_FILE)
    try:
        existing = _read_vault_raw(root)
    except VaultCorrupt:
        bak = _backup_corrupt(p)
        raise VaultCorrupt("%s is not valid JSON, so nothing was saved. It was backed up to %s. Fix or "
                           "restore it (python3 .gatekeeper/vault.py doctor), then try again." % (p, bak))
    merged = {k: v for k, v in existing.items() if not NAME_RE.match(k)}
    merged.update(data)
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(merged, f, indent=2, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def _atomic_write(path, text, mode=0o600):
    tmp = "%s.tmp-%d" % (path, os.getpid())
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


# ---------------------------------------------------------------- master key
# One random key per user encrypts vault values and keys their hashes. It lives in a file outside every
# project (~/.gatekeeper/keys/<service>.key, mode 600). Not in the Keychain: a sandboxed script can read
# the Keychain with `security find-generic-password`, but `harden --sandbox` can make this file
# unreadable to every command Claude runs. Only Gatekeeper's hooks and the user's own terminal read it.

KEY_DIR = os.path.join("~", VAULT_DIR, "keys")


def key_service():
    """Key name: `gatekeeper` in releases, `gatekeeper-dev` in -dev builds, so a branch build never touches
    the installed release's key."""
    s = os.environ.get("GATEKEEPER_KEY_SERVICE") or ""
    if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", s) and not s.startswith("."):
        return s
    return "gatekeeper-dev" if RELEASE.endswith("-dev") else "gatekeeper"


def key_file():
    test = os.environ.get("GATEKEEPER_KEY_FILE")
    if test and os.environ.get("GATEKEEPER_TESTING") == "1":
        return test
    return os.path.join(os.path.expanduser(KEY_DIR), key_service() + ".key")


class KeyError_(Exception):
    pass


def master_key(create=False):
    """The 32-byte master key, or None if there is none yet (and CREATE is false). A key file that is
    unreadable or malformed raises KeyError_: never silently replaced, or every stored value would be lost."""
    p = key_file()
    try:
        with open(p) as f:
            text = f.read().strip()
    except FileNotFoundError:
        if not create:
            return None
        import secrets
        os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return master_key(create=False)  # another hook made it a moment ago
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32) + "\n")
        return master_key(create=False)
    except OSError as e:
        raise KeyError_("can't read the key file %s (%s)" % (p, e.strerror or e))
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise KeyError_("the key file %s is damaged (expected 64 hex characters)" % p)
    return bytes.fromhex(text)


def derive_key(master, purpose, salt):
    """A separate key per purpose ('enc', 'hash') and per vault (SALT is random, stored in the vault file),
    so moving or renaming the project folder doesn't lose access."""
    import hashlib
    import hmac
    return hmac.new(master, b"gatekeeper/" + purpose.encode() + b"/" + salt.encode(), hashlib.sha256).digest()


def key_status():
    """(state, detail) for doctor: state is ok, missing, open (readable by others) or error."""
    p = key_file()
    try:
        k = master_key()
    except KeyError_ as e:
        return "error", str(e)
    if k is None:
        return "missing", "%s (made when the vault is first encrypted)" % p
    mode = os.stat(p).st_mode & 0o777
    if mode & 0o077:
        return "open", "%s is readable by other users (mode %o); run: chmod 600 %s" % (p, mode, p)
    return "ok", p


def load_config(root):
    """Settings. A config.json that can't be parsed is kept as config.json.corrupt-<time> and read as the
    safe default (guard on, ask), never as 'no settings', so it can't switch protection off."""
    if _TICKET is not None:
        c = _TICKET["ctx"]
        return {"mode": c["mode"], "protect": c["protect"], "disable_requested": c["disable_ok"]}
    p = os.path.join(vault_dir(root), CONFIG_FILE)
    try:
        with open(p) as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
        raise ValueError("not an object")
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        try:
            if not glob.glob(p + ".corrupt-*"):
                shutil.copy2(p, "%s.corrupt-%d" % (p, int(time.time())))
        except OSError:
            pass
        return {"guard": True, "mode": "ask", "_corrupt": True}


def load_allowlist(root):
    if _TICKET is not None:
        return set(_TICKET["ctx"]["allow"])
    p = os.path.join(vault_dir(root), ALLOW_FILE)
    try:
        with open(p) as f:
            return {line.strip() for line in f if line.strip() and not line.startswith("#")}
    except OSError:
        return set()


PROTECT_KEYS = ("ips", "private_ips", "rds", "endpoints", "domains", "secrets", "aws_ids", "public_domains")
DEFAULT_PROTECT = {"ips": True, "private_ips": True, "rds": True, "endpoints": True, "domains": True,
                   "secrets": True, "aws_ids": True, "public_domains": False}
PROTECT_HELP = {
    "ips": "public IP addresses (78.23.42.3)",
    "private_ips": "private IP addresses (10.x, 172.16-31.x, 192.168.x)",
    "rds": "RDS and other database endpoints (x.rds.amazonaws.com, db.yourcompany.com, *.mongodb.net)",
    "endpoints": "hosts inside URLs and SSH targets (https://api.yourcompany.com/v1, root@server)",
    "domains": "any other domain name (yourcompany.com, staging.yourapp.in)",
    "secrets": "passwords, tokens, API keys, private keys, KEY=value secrets, connection strings",
    "aws_ids": "AWS account IDs in ARNs and next to the words 'account id' (123456789012)",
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
    cfg.pop("_corrupt", None)
    _atomic_write(os.path.join(d, CONFIG_FILE), json.dumps(cfg, indent=2))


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
    try:
        ip = ipaddress.ip_address((value.strip().strip("[]") if ":" in value and "." not in value else host)
                                  .strip("[]"))
    except ValueError:
        ip = None
    for entry in allow:
        e = entry.strip().lower()
        if not e:
            continue
        if e.endswith("!"):
            e = e[:-1]  # a broad entry the user confirmed
        elif too_broad_allow(e):
            continue  # 'com' or 'amazonaws.com' in the allow list must not switch detection off
        if ip is not None and re.fullmatch(r"[0-9a-f.:]+/\d{1,3}", e):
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


def _encoded_forms(value):
    """The value as commands commonly print it: raw, base64, URL-encoded, JSON-escaped."""
    import base64
    import urllib.parse
    raw = value.encode("utf-8")
    forms = {value, urllib.parse.quote(value, safe=""), urllib.parse.quote_plus(value),
             json.dumps(value)[1:-1]}
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        b = enc(raw).decode("ascii")
        forms.update({b, b.rstrip("=")})
    return sorted((f for f in forms if f), key=len, reverse=True)


ENCODED_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}|(?:[0-9a-fA-F]{2}){4,}")


def mask_decoded(text, vault):
    """Second pass over command output: decode base64 and hex looking words and mask any that contain a
    stored value (e.g. base64 of 'user:' + password), and mask values printed backwards."""
    import base64
    import binascii
    vals = [(n, v) for n, v in vault.items() if len(v) >= 4]
    if not vals:
        return text
    for n, v in vals:
        text = text.replace(v[::-1], "{{%s}}" % n)

    def repl(m):
        tok = m.group(0)
        for dec in (lambda t: base64.b64decode(t + "=" * (-len(t) % 4), validate=False),
                    lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)),
                    lambda t: binascii.unhexlify(t)):
            try:
                raw = dec(tok).decode("utf-8", "ignore")
            except (ValueError, binascii.Error):
                continue
            for n, v in vals:
                if v in raw:
                    return "{{%s:encoded}}" % n
        return tok
    return ENCODED_TOKEN.sub(repl, text)


def mask(text, vault, encoded=False):
    """Replace vault values in TEXT with {{NAME}}. Values of 3 characters match as whole words only;
    with ENCODED, base64 / URL / JSON-escaped forms are masked too."""
    for name, value in sorted(vault.items(), key=lambda kv: -len(kv[1])):
        if len(value) < 3:
            continue
        forms = _encoded_forms(value) if encoded and len(value) >= 4 else [value]
        for form in forms:
            if len(form) >= 4:
                text = text.replace(form, "{{%s}}" % name)
            else:
                text = re.sub(r"(?<![\w])%s(?![\w])" % re.escape(form), "{{%s}}" % name, text)
    return text


# ---------------------------------------------------------------- detection

PRIVATE_IP = re.compile(
    r"^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|255\.)"
)
IPV6 = re.compile(r"(?<![\w:.])([0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})(?![\w:.])")
IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?::\d{2,5})?(?![\w.]*\d)")
CRED_URI = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@'\"]+:[^\s@'\"]+@[^\s'\"<>]+")
DB_HOST = re.compile(
    r"\b[\w-]+(?:\.[\w-]+)*\.(?:rds\.amazonaws\.com|cache\.amazonaws\.com|"
    r"database\.windows\.net|documents\.azure\.com|mongodb\.net|supabase\.co|"
    r"pooler\.supabase\.com|neon\.tech|psdb\.cloud|upstash\.io|redis-cloud\.com|"
    r"redislabs\.com|aivencloud\.com|cockroachlabs\.cloud|db\.ondigitalocean\.com|"
    r"elephantsql\.com|firebaseio\.com)\b"
)
EMAIL_DOMAIN = re.compile(r"(?<=[\w.+-])@((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24})(?![\w-])")
S3_BUCKET = re.compile(r"(?i)\bs3a?://([a-z0-9][a-z0-9.-]{2,62})|\barn:aws[\w-]*:s3:::([a-z0-9][a-z0-9.-]{2,62})"
                       r"|\b([a-z0-9][a-z0-9.-]{2,62})\.s3[.-](?:[a-z0-9-]+\.)?amazonaws\.com")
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


CLOUD_REGION = re.compile(r"(?:us|eu|ap|sa|ca|me|af|il|mx|cn)(?:-gov)?-[a-z]+-\d")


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
    # Cloud region labels (eu-west-1, us-east-2, ap-south-1) mean a provisioned endpoint, not a public site.
    if any(CLOUD_REGION.fullmatch(l) for l in left):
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
    "gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com", "proton.me", "protonmail.com",
    "mysql.com", "mongodb.com", "redis.io", "nginx.org", "nginx.com", "kubernetes.io", "golang.org", "go.dev",
    "rust-lang.org", "php.net", "ruby-lang.org", "java.com", "oracle.com", "jetbrains.com", "figma.com",
}


EXACT_ONLY_PUBLIC = {"example.com", "example.org", "example.net"}
PUBLIC_SITE_LABELS = {"www", "docs", "doc", "console", "status", "help", "support", "signin", "developer",
                      "developers", "blog", "community", "download", "downloads", "learn", "registry"}


def is_public_site(host):
    """The bare public site (github.com) or its well-known front-end (www., docs., console.), nothing deeper."""
    h = _host_of(host)
    for d in PUBLIC_DOMAINS:
        if h == d:
            return True
        if h.endswith("." + d) and h[: -len(d) - 1] in PUBLIC_SITE_LABELS and d not in EXACT_ONLY_PUBLIC:
            return True
    return False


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
    if labels[0] in CODE_REF_ROOTS:
        return False  # config.db.host, process.env.name
    if tld not in COMMON_TLDS and not (len(labels) >= 3 and len(tld) == 2 and labels[-2] not in CODE_WORDS):
        return False
    if len(labels) == 2 and (tld in AMBIGUOUS_TLDS or labels[0] in CODE_WORDS):
        return False
    return True


HOST_KINDS = ("SERVER_IP", "PRIVATE_IP", "DB_HOST", "RDS_ENDPOINT", "SERVER_HOST", "ENDPOINT", "DOMAIN")


def load_watchlist(root):
    if _TICKET is not None:
        return list(_TICKET["ctx"]["watch"])
    p = os.path.join(vault_dir(root), "guard-watch.txt")
    try:
        with open(p) as f:
            return [l.strip().lower() for l in f if l.strip() and not l.startswith("#")]
    except OSError:
        return []


# ---------------------------------------------------------------- organisation rules file
#
# One plain-text file says what your organisation treats as secret: RDS/Redis/ALB hosts, server IPs,
# AWS account IDs, internal domains and names. Files are merged (all that exist):
#   <project>/gatekeeper.rules          commit it so the whole team gets the same rules
#   <project>/.gatekeeper/guard-rules.txt   local to this machine and project
#   ~/.gatekeeper/rules.txt             all your projects
#   $GATEKEEPER_RULES                   extra file(s), separated by ':'

RULES_PROJECT_FILE = "gatekeeper.rules"
RULES_LOCAL_FILE = "guard-rules.txt"
RULE_KINDS = {
    # kind: (placeholder name, what the pattern means)
    "domain": ("INTERNAL_DOMAIN", "a domain and every subdomain of it: corp.example.in"),
    "host": ("SERVER_HOST", "a host name pattern, * = anything: app-*.internal"),
    "rds": ("RDS_ENDPOINT", "a database host pattern: *.rds.amazonaws.com, *.proxy-*.amazonaws.com"),
    "redis": ("REDIS_HOST", "a Redis/cache host pattern: *.cache.amazonaws.com"),
    "alb": ("ALB_HOST", "a load balancer host pattern: *.elb.amazonaws.com"),
    "endpoint": ("ENDPOINT", "any other endpoint host pattern: *.execute-api.*.amazonaws.com"),
    "ip": ("SERVER_IP", "an IP address or CIDR range: 203.0.113.0/24, 10.20.0.0/16"),
    "aws_account": ("AWS_ACCOUNT_ID", "a 12-digit AWS account ID, or `any` for every 12-digit ID in an ARN"),
    "name": ("INTERNAL_NAME", "an internal name pattern (cluster, bucket, project, host): acme-prod-*"),
    "text": ("SECRET_TEXT", "an exact word or phrase, for example a codename"),
    "regex": ("SECRET_MATCH", "a regular expression for anything else"),
}
RULES_TEMPLATE = """# Gatekeeper rules: what this organisation treats as secret.
# One rule per line:  kind: pattern      (# starts a comment; * matches anything)
# Everything matching is replaced by a placeholder like {{RDS_ENDPOINT}} before Claude sees it.
# Claude cannot read this file. Real values only ever live in .gatekeeper/vault.json.
#
# Kinds: domain, host, rds, redis, alb, endpoint, ip, aws_account, name, text, regex
#
# --- Databases (RDS, Aurora, Redis/ElastiCache) ---
rds: *.rds.amazonaws.com
rds: *.proxy-*.amazonaws.com
redis: *.cache.amazonaws.com
#
# --- Load balancers (ALB / ELB / NLB) ---
alb: *.elb.amazonaws.com
alb: *.elb.*.amazonaws.com
#
# --- Servers: your own public IPs and private ranges ---
# ip: 203.0.113.10
# ip: 203.0.113.0/24
# ip: 10.20.0.0/16
#
# --- AWS account IDs: list yours, or `any` to catch every 12-digit ID in ARNs ---
# aws_account: 123456789012
aws_account: any
#
# --- Internal domains (the domain and all its subdomains) ---
# domain: yourcompany.in
# domain: yourcompany.internal
#
# --- Internal names: clusters, buckets, projects, hosts ---
# name: yourco-prod-*
# name: yourco-staging-*
#
# --- Anything else ---
# text: Project-Falcon
# regex: \\bFALCON-[0-9]{6}\\b
"""


def rules_files(root):
    paths = [os.path.join(root, RULES_PROJECT_FILE), os.path.join(vault_dir(root), RULES_LOCAL_FILE),
             os.path.join(os.path.expanduser("~"), VAULT_DIR, "rules.txt")]
    for extra in (os.environ.get("GATEKEEPER_RULES") or "").split(os.pathsep):
        if extra.strip():
            paths.append(os.path.expanduser(extra.strip()))
    seen, out = set(), []
    for pth in paths:
        pth = os.path.abspath(pth)
        if pth not in seen and os.path.isfile(pth):
            seen.add(pth)
            out.append(pth)
    return out


def parse_rules(root):
    """Return (rules, problems): rules = [(kind, pattern)], problems = ["file:line: message"]."""
    rules, problems = [], []
    for path in rules_files(root):
        try:
            with open(path) as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        for n, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            kind, sep, pat = line.partition(":")
            kind, pat = kind.strip().lower(), pat.strip()
            if kind != "regex":
                pat = re.sub(r"\s+#.*$", "", pat).strip()
            where = "%s:%d" % (os.path.basename(path), n)
            if not sep or kind not in RULE_KINDS:
                problems.append("%s: unknown kind %r (use: %s)" % (where, kind, ", ".join(RULE_KINDS)))
            elif not pat:
                problems.append("%s: %s has no pattern" % (where, kind))
            elif kind == "regex":
                try:
                    re.compile(pat)
                except re.error as e:
                    problems.append("%s: bad regex (%s)" % (where, e))
                else:
                    rules.append((kind, pat))
            elif kind == "ip" and not _valid_ip_rule(pat):
                problems.append("%s: %r is not an IP address or CIDR range" % (where, pat))
            elif kind == "aws_account" and pat.lower() != "any" and not re.fullmatch(r"\d{12}", pat):
                problems.append("%s: an AWS account ID has 12 digits (or write `any`)" % where)
            else:
                rules.append((kind, pat))
    return rules, problems


def load_rules(root):
    if _TICKET is not None:
        return [tuple(r) for r in _TICKET["ctx"]["rules"]]
    return parse_rules(root)[0]


def _valid_ip_rule(pat):
    try:
        ipaddress.ip_network(pat, strict=False)
        return True
    except ValueError:
        return False


def _glob_regex(pat):
    body = "".join("[A-Za-z0-9_.-]*" if ch == "*" else re.escape(ch) for ch in pat)
    return re.compile(r"(?<![\w.-])" + body + r"(?![\w-])", re.I)


def rule_findings(text, rules):
    """[(placeholder name, value)] for everything in TEXT that the rules say is secret."""
    out = []
    for kind, pat in rules:
        name = RULE_KINDS[kind][0]
        if kind == "domain":
            dom = re.escape(pat.lower().lstrip("*.").rstrip("."))
            rx = re.compile(r"(?<![\w.-])(?:[A-Za-z0-9_-]+\.)*" + dom + r"(?![\w-])", re.I)
        elif kind in ("host", "rds", "redis", "alb", "endpoint", "name"):
            rx = _glob_regex(pat)
        elif kind == "text":
            rx = re.compile(r"(?<![\w])" + re.escape(pat) + r"(?![\w])", re.I)
        elif kind == "regex":
            rx = re.compile(pat)
        elif kind == "aws_account":
            body = r"\d{12}" if pat.lower() == "any" else re.escape(pat)
            rx = re.compile(r"(?<!\d)" + body + r"(?!\d)")
            if pat.lower() == "any":
                for m in AWS_ACCOUNT_CONTEXT.finditer(text):
                    out.append((name, next(g for g in m.groups() if g)))
                continue
        elif kind == "ip":
            try:
                net = ipaddress.ip_network(pat, strict=False)
            except ValueError:
                continue
            for m in IPV4.finditer(text):
                try:
                    ip = ipaddress.ip_address(m.group(1))
                except ValueError:
                    continue
                if ip in net:
                    out.append(("PRIVATE_IP" if ip.is_private else "SERVER_IP", m.group(1)))
            continue
        else:
            continue
        for m in rx.finditer(text):
            val = m.group(0)
            if kind == "regex" and m.groups():
                val = next((g for g in m.groups() if g), val)
            if val:
                out.append((name, val))
    return out


AWS_ACCOUNT_CONTEXT = re.compile(
    r"(?i)(?:arn:aws[\w-]*:[a-z0-9-]*:[a-z0-9-]*:(\d{12})(?=:)|"
    r"\baccount[\s_-]*(?:id|number|no\.?)?\s*(?:is|=|:|-)?\s*[\"']?(\d{12})(?!\d)|"
    r"\b(\d{12})\.dkr\.ecr\.)")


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
    r"(PASS|PASSWORD|PASSWD|PWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL|"
    r"DSN|DATABASE_URL|DB_URL|CONNECTION_STRING|DB_HOST|DB_USER|HOST|SERVER_IP|IP_ADDRESS|ENDPOINT)",
    re.I,
)
KV_LINE = re.compile(r"(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*(?:=|:\s)\s*(.+?)\s*$")
BEARER = re.compile(r"(?i)\b(?:authorization\s*[:=]\s*)?(?:bearer|token|basic)\s+([A-Za-z0-9._~+/=-]{12,})")
SAID_NOT_VALUE = (r"hash|encod|encrypt|undefined|null|missing|expired|invalid|incorrect|wrong|empty|required|"
                  r"stored|saved|rotated|reset|changed|leaked|blank|correct|too[-_]?short|placeholder")
SAID_SECRET = re.compile(r"(?i)\b(password|passwd|passcode|secret|api[ _-]?key|token|pin)\s+(?:is|=|:)\s*"
                         r"[\"']?([^\s\"',;]{4,})")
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


PUBLIC_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
                    "208.67.222.222", "208.67.220.220", "2001:4860:4860::8888", "2001:4860:4860::8844",
                    "2606:4700:4700::1111", "2606:4700:4700::1001"}
PLACEHOLDER_DOMAINS = {"example.com", "example.org", "example.net", "test.com", "test.org", "test.net",
                       "domain.com", "yourdomain.com", "your-domain.com", "foo.com", "bar.com", "foobar.com",
                       "acme.com", "email.com", "company.com", "mydomain.com", "sample.com"}
PLACEHOLDER_TLDS = {"test", "example", "invalid", "localhost"}
JS_WORDS = {"target", "prototype", "customer", "params", "param", "user", "users", "event", "order", "item",
            "items", "data", "props", "state", "value", "values", "body", "query", "error", "err", "response",
            "request", "result", "results", "element", "el", "node", "window", "document", "array", "object",
            "string", "number", "map", "list", "model", "models", "form", "field", "fields", "input", "ctx",
            "self", "this", "args", "opts", "options", "config", "settings", "payload", "record", "row", "doc",
            "schema", "router", "req", "res", "e", "evt", "obj", "arr", "str", "math", "json", "console",
            "promise", "date", "process", "module", "exports", "require", "import", "instance", "store", "context",
            "session", "account", "profile", "product", "cart", "page", "component", "view", "controller"}


def is_placeholder_host(value):
    """example.com, test@test.com, *.example.com, *.test, cluster0.example.mongodb.net."""
    h = _host_of(value)
    if not h or "." not in h:
        return False
    labels = h.split(".")
    if labels[-1] in PLACEHOLDER_TLDS or "example" in labels[:-2]:
        return True  # *.test, or cluster0.example.mongodb.net (a provider's documented example host)
    return h in PLACEHOLDER_DOMAINS or h.startswith("www.") and h[4:] in PLACEHOLDER_DOMAINS


def looks_like_code(host):
    """event.target.id, Array.prototype.at, orderCustomer.id: identifiers joined by dots, not a host."""
    labels = host.split(".")
    if any(re.search(r"[a-z][A-Z]", l) or (l[:1].isupper() and not l.isupper()) for l in labels):
        return True
    low = [l.lower() for l in labels]
    return len(low) >= 2 and low[0] in JS_WORDS and low[1] in JS_WORDS


def is_weak_value(v):
    """Values too ordinary to block in messages and code: short or dictionary-like words ('admin', 'grazy',
    'postgres', 'app'). They are still masked in `run` output. Numbers (PINs, ports-like secrets) and
    anything with mixed character classes are strong."""
    if len(v) < 3:
        return True
    if v.isalpha() and (v.islower() or v.istitle() or v.isupper()) and len(v) < 12:
        return True
    return v.lower() in HARMLESS_VALUES or v.lower() in PLAIN_WORDS


CODE_REF_ROOTS = {"process", "config", "this", "self", "window", "document", "os", "sys", "module", "exports",
                  "props", "state", "req", "res", "request", "response", "env", "settings", "import", "ctx",
                  "options", "opts", "args", "params"}
CODE_REF = re.compile(r"^(?:process\.env|os\.environ|import\.meta\.env|(?:%s)\.)|\(\)?;?$" % "|".join(
    ["process", "config", "this", "self", "window", "settings", "env", "ctx", "options", "opts", "args", "params",
     "props", "state", "req", "res"]))
DEFANG = re.compile(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", re.I)


def detect(text, vault=None, allow=frozenset(), watch=(), protect=None, rules=(), kv=True):
    """Return a list of (suggested_name, value) for secrets found in text.

    PROTECT switches categories on/off (see DEFAULT_PROTECT); ALLOW is the guard-allow.txt set
    (exact values, domains incl. subdomains, URLs, IPs, CIDR ranges); WATCH lists domains that are
    always treated as secrets."""
    p = dict(DEFAULT_PROTECT)
    p.update(protect or {})
    found = []
    seen = set()
    # Defanged forms (78[.]23[.]42[.]3, host(dot)com): check the refanged text too, and store the value
    # as it was written so the rewrite finds it.
    refanged = DEFANG.sub(".", text)
    if refanged != text:
        extra = detect(refanged, vault, allow, watch, protect, rules, kv)
        found_defanged = []
        for n, v in extra:
            rx = r"(?:\[\.\]|\(\.\)|\[dot\]|\(dot\)|\.)".join(re.escape(part) for part in v.split("."))
            m = re.search(rx, text, re.I)
            if m and m.group(0) != v:
                found_defanged.append((n, m.group(0)))
                seen.add(m.group(0))
        found.extend(found_defanged)

    def watched(v):
        h = _host_of(v)
        return bool(watch) and any(w in h for w in watch)

    def add(name, value, hostish=False, explicit=False, from_vault=False):
        value = _clean_value(value)
        if (not value or value in seen or value.lower() in HARMLESS_VALUES
                or _is_placeholder(value) or is_allowed(value, allow)):
            return
        if not from_vault and not watched(value) and (is_placeholder_host(value) or _host_of(value) in PUBLIC_RESOLVERS):
            return  # example.com hosts, test@test.com, 8.8.8.8: placeholders and public services
        if hostish and not p.get("public_domains") and not watched(value):
            # Said to be a db/server/host ("my db is x.y.com"): only the bare public site itself is exempt,
            # so a subdomain under amazon.com, azure.com and the like is still caught.
            if is_public_site(value) if explicit else (is_public_site(value) or is_public_domain(value)):
                return
        seen.add(value)
        found.append((name, value))

    if isinstance(vault, VaultIndex):
        for name, value in vault.find(text):  # by keyed hash: same rules as below, nothing decrypted
            add(name, value, from_vault=True)
    for name, value in (vault or {}).items() if isinstance(vault, dict) else ():
        if is_weak_value(value):
            continue  # 'admin', 'grazy', 'app': ordinary words can't be enforced in messages and code
        if len(value) >= 8 and value in text:
            add(name, value, from_vault=True)
        elif len(value) >= 3 and re.search(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(value), text):
            add(name, value, from_vault=True)
    for name, value in rule_findings(text, rules):
        add(name, value)
    if p["secrets"]:
        for m in TOKENS[-1:][0][1].finditer(text):  # private keys first: they contain other matches
            add("PRIVATE_KEY", m.group(0))
        for m in CRED_URI.finditer(text):
            uri = m.group(0)
            creds = uri.split("://", 1)[-1].split("@", 1)[0]
            if re.fullmatch(r"(?:<[^>]*>|\{\{\w+\}\}|\$\{?\w+\}?|\*+|x+|user(?:name)?|pass(?:word)?)"
                            r"(?::(?:<[^>]*>|\{\{\w+\}\}|\$\{?\w+\}?|\*+|x+|pass(?:word)?))?", creds, re.I):
                continue  # mongodb://<user>:<password>@... is a template, not a credential
            scheme = uri.split("://", 1)[0].lower()
            add("DATABASE_URL" if scheme.startswith(("postgres", "mysql", "mongodb", "redis", "mssql",
                                                     "sqlserver", "amqp")) else "SECRET_URL", uri)
        for rx in ((KV_LINE, KV_INLINE) if kv else ()):
            for m in rx.finditer(text):
                key, value = m.group(1), m.group(2)
                if (PLACEHOLDER_RE.search(value) or re.match(r"\$\{?[A-Za-z_]", value)
                        or CODE_REF.search(value.strip("\"';,"))):
                    continue  # already a placeholder or a variable reference, maybe with words after it
                if SECRET_KEY_NAMES.search(key):
                    add(re.sub(r"[^A-Z0-9_]", "_", key.upper()), value, hostish=True)
        for m in BEARER.finditer(text):
            if re.search(r"\d", m.group(1)) and not PLACEHOLDER_RE.search(m.group(1)):
                add("BEARER_TOKEN", m.group(1))
        for m in SAID_SECRET.finditer(text):
            v = m.group(2).rstrip(".")
            if PLACEHOLDER_RE.search(v) or _is_placeholder(v) or CODE_REF.search(v) or "." in v:
                continue  # 'the secret is process.env.JWT_SECRET' names a variable, not a value
            if re.fullmatch(r"[a-z]+(?:[0-9]*)(?:-[a-z0-9]+)+", v) or re.search(SAID_NOT_VALUE, v.lower()):
                continue  # 'base64-encoded', 'bcrypt-hashed', 'invalid', 'expired': descriptions
            if re.search(r"\d", v) or (len(v) >= 8 and not v.isalpha()):
                add(re.sub(r"\W+", "_", m.group(1).upper()).strip("_"), v)
        for name, rx in TOKENS[:-1]:
            for m in rx.finditer(text):
                add(name, m.group(0))
    if p["rds"]:
        for m in DB_HOST.finditer(text):
            v = m.group(0)
            add("RDS_ENDPOINT" if ".rds.amazonaws.com" in v.lower() else "DB_HOST", v)
    for m in CONTEXT_HOST.finditer(text):
        host = m.group(1)
        nxt = text[m.end(1):m.end(1) + 1]
        if (nxt and (nxt.isalnum() or nxt in "_(")) or host.split(".", 1)[0].lower() in CODE_REF_ROOTS:
            continue  # process.env.DB_HOST, config.db.host(): code, not a host name
        last = host.rsplit(".", 1)[-1].lower()
        if (last.isalpha() and len(last) >= 2 and last not in FILE_EXTENSIONS
                and not re.fullmatch(r"\d+(\.\d+)+", host)):
            is_db = bool(re.search(r"(?i)\b(db|database|rds|redis|mongo|mysql|postgres)", m.group(0)))
            if (p["rds"] if is_db else p["endpoints"]) or watched(host):
                name = ("RDS_ENDPOINT" if ".rds.amazonaws.com" in host.lower() else "DB_HOST") if is_db else "SERVER_HOST"
                add(name, m.group(0)[m.start(1) - m.start():], hostish=True, explicit=True)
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
    if p["endpoints"]:
        for m in S3_BUCKET.finditer(text):
            b = next(g for g in m.groups() if g)
            if not is_placeholder_host(b + ".x") and b.lower() not in ("bucket", "my-bucket", "your-bucket",
                                                                        "bucket-name", "example-bucket"):
                add("S3_BUCKET", b)
    for m in SSH_HOST.finditer(text):
        if p["endpoints"] or watched(m.group(1)):
            add("SERVER_HOST", m.group(1), hostish=True)
    for m in HOSTNAME.finditer(text):
        host, port = m.group(1), m.group(2)
        nxt = text[m.end():m.end() + 3]
        kind = classify_host(host, port)
        if (not watched(host) and not kind
                and (looks_like_code(host) or re.match(r"\s*[(=\[]", nxt))):
            continue  # event.target.id, Array.prototype.at, user.save(): code, not a host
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
    for m in EMAIL_DOMAIN.finditer(text):
        host = m.group(1)
        if is_placeholder_host(host) and not watched(host):
            continue
        if watched(host) or (p["domains"] and domain_like(host)):
            add("DOMAIN", host, hostish=True)
    for m in IPV4.finditer(text):
        ip = m.group(1)
        if re.search(r"(?i)\b(?:v|ver|versions?|releases?|rev)\s*[:=]?\s*$", text[max(0, m.start(1) - 12):m.start(1)]):
            continue  # "version 1.2.3.4" / "versions: 1.2.3.4" is a version number
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue  # 999.999.999.999 is not an address
        if re.match(r"^(127\.|0\.|255\.|169\.254\.)", ip):
            continue
        if PRIVATE_IP.match(ip):
            if p["private_ips"]:
                add("PRIVATE_IP", ip)
        elif p["ips"]:
            add("SERVER_IP", ip)
    if p.get("aws_ids"):
        for m in AWS_ACCOUNT_CONTEXT.finditer(text):
            add("AWS_ACCOUNT_ID", next(g for g in m.groups() if g))
    if p["ips"]:
        for m in IPV6.finditer(text):
            v = m.group(1)
            try:
                ip = ipaddress.ip_address(v)
            except ValueError:
                continue
            if (not ip.is_global and not ip.is_private) or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
                continue
            if sum(1 for g in v.split(":") if g) < 3 and "::" not in v:
                continue
            if sum(1 for g in v.split(":") if g) < 2 or v.count(":") < 3:
                continue  # too short to be an address ("a::b", "12:30")
            if ip.is_private:
                if p["private_ips"]:
                    add("PRIVATE_IP", v)
            else:
                add("SERVER_IP", v)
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


def store_findings(root, findings, save=True, vault=None):
    """Save findings in the vault, reusing names for known values. Returns [(name, is_new)].
    With save=False, work out the same names without writing (for --dry-run)."""
    vault = dict(load_vault(root) if vault is None else vault)
    by_value = {v: k for k, v in vault.items()}
    out = []
    taken = set(_TICKET["index"]) if _TICKET is not None else set()
    for name, value in findings:
        known = by_value.get(value) or ticket_known_name(value)
        if known:
            out.append((known, False))
            continue
        base = re.sub(r"[^A-Z0-9_]", "_", name.upper()) or "SECRET"
        if not base[0].isalpha():
            base = "S_" + base
        final, i = base, 2
        while final in vault or final in taken:
            final = "%s_%d" % (base, i)
            i += 1
        vault[final] = value
        by_value[value] = final
        out.append((final, True))
    if save:
        save_vault(root, vault)
    return out


# ---------------------------------------------------------------- protected files

SAFE_ENV_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")


CREDENTIAL_FILES = {"credentials.json", "credentials", "service-account.json", "serviceaccount.json",
                    "client_secret.json", "client_secrets.json", "secrets.json", "secrets.yml", "secrets.yaml",
                    ".npmrc", ".pypirc", ".netrc", ".pgpass", ".my.cnf", ".git-credentials", "credentials.csv",
                    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}
GATEKEEPER_PRIVATE = {"vault.json", "vault.enc.json", "guard-rules.txt", "rules.txt", "config.json", "guard-allow.txt",
                      "guard-watch.txt", "guard.log", "last-reply.revealed.md"}


def _path_parts(path):
    return [p for p in path.replace("\\", "/").split("/") if p and p != "."]


def is_protected_path(path, write=False):
    """Paths Claude may not read (and with WRITE, may not change). Case-insensitive, because macOS and
    Windows treat .ENV and .env as the same file."""
    parts = [p.lower() for p in _path_parts(path)]
    if not parts:
        return False
    base = parts[-1]
    if VAULT_DIR in parts[:-1]:
        if write:
            return True  # nothing inside .gatekeeper/ is Claude's to change
        if base in GATEKEEPER_PRIVATE or base.endswith(".revealed.md") or base.startswith("vault.json"):
            return True
    if base == RULES_PROJECT_FILE or base.startswith(DEPOSIT_PREFIX):
        return True
    if any(re.fullmatch(r"gatekeeper-\d+", p) for p in parts):
        return True  # /tmp/gatekeeper-<uid>/tickets: one-time tickets for the helper
    if fnmatch.fnmatch(base, "*.revealed.*") or base.endswith(".revealed"):
        return True
    if re.fullmatch(r"\.env(\..+)?", base) and not base.endswith(SAFE_ENV_SUFFIXES):
        return True
    if base.endswith(".env") and not base.startswith((".env.",)) and base != ".env":
        return True  # prod.env, secrets.env
    if re.search(r"\.env\.[\w.-]+$", base) and not base.endswith(SAFE_ENV_SUFFIXES):
        return True  # app.env.local
    if base in CREDENTIAL_FILES or base.endswith((".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")):
        return True
    return False


BASH_PROTECTED = re.compile(
    r"(?:^|[\s/'\"=<>|;&(])(?:\.env(?:\.(?!example|sample|template|dist|defaults)[\w.-]+)?|"
    r"vault(?:\.enc)?\.json|gatekeeper\.rules|guard-rules\.txt|[\w.-]+\.revealed(?:\.[\w]+)?|id_rsa|id_ed25519|[\w.-]+\.pem)(?=$|[\s'\";|&)<>])"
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
    if _TICKET is not None:
        deposit("mode", "off" if mode == "off" else "on")
        return
    d = ensure_vault_dir(root)
    cfg = load_config(root)
    if mode == "on":
        mode = cfg.get("mode_before_off") if cfg.get("mode_before_off") in ("ask", "auto", "manual") else "ask"
    elif mode == "off" and cfg.get("mode") in ("ask", "auto", "manual"):
        cfg["mode_before_off"] = cfg["mode"]
    cfg["mode"] = mode
    cfg["guard"] = mode != "off"
    cfg.pop("_corrupt", None)
    _atomic_write(os.path.join(d, CONFIG_FILE), json.dumps(cfg, indent=2))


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


RELEASE = "2.6.0-dev"  # keep equal to .claude-plugin/plugin.json (a test checks it)


def _plugin_version():
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, "..", ".claude-plugin", "plugin.json"),
                 os.path.join(os.environ.get("CLAUDE_PLUGIN_ROOT", ""), ".claude-plugin", "plugin.json")):
        try:
            with open(cand) as f:
                return json.load(f)["version"]
        except (OSError, ValueError, KeyError):
            continue
    return RELEASE


VERSION = _plugin_version()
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
    if _TICKET is not None:
        return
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
    try:
        vault_values(root)
        vstate = ("ok, encrypted (%s)" % VAULT_ENC_FILE if os.path.exists(_enc_path(root)) else
                  "ok, NOT encrypted (vault.json; needs openssl)")
    except VaultCorrupt as e:
        vstate = ("CORRUPT: %s. Messages are blocked until you fix or restore it (see *.corrupt-* backups)"
                  % (str(e) if " " in str(e) else "not valid"))
    except KeyError_ as e:
        vstate = "LOCKED: %s. Restore the key file from a backup" % e
    print("  vault            : %s" % vstate)
    kstate, kdetail = key_status()
    print("  master key       : %s" % ({"ok": "ok, ", "missing": "not made yet: ", "open": "WARNING: ",
                                          "error": "ERROR: "}[kstate] + kdetail))
    print("  openssl          : %s" % (shutil.which("openssl") or
                                       "not found: vault values stay unencrypted on disk"))
    if load_config(root).get("_corrupt"):
        print("  config.json      : CORRUPT: using safe defaults (guard on). A copy is in config.json.corrupt-*")
    vault = load_vault(root)
    weak = sorted(k for k, v in vault.items() if is_weak_value(v))
    print("  stored secrets   : %d%s" % (len(vault), (" (%d ordinary words, not blocked in messages: %s)"
                                                      % (len(weak), ", ".join(weak[:6]))) if weak else ""))
    print("  rendered files   : %d (hidden from Claude)" % len(rendered_files(root)))
    hs_ = hardening_state(root)
    hardened, sandboxed, key_hidden, no_escape = (hs_["hardened"], hs_["sandboxed"], hs_["key_hidden"],
                                                  hs_["no_escape"])
    state = "not set; run `vault.py harden --sandbox` for an OS-level backstop"
    if hardened:
        state = "deny rules set" + (", sandbox on" if sandboxed else ", sandbox off")
        if sandboxed and not (key_hidden and no_escape):
            state += " (from an older version: run `vault.py harden --sandbox` again to hide the key and stop " \
                     "commands asking to leave the sandbox)"
    print("  Claude Code rules: %s" % state)
    p = get_protect(root)
    print("  protecting       : %s" % (", ".join(k for k in PROTECT_KEYS if p[k]) or "(nothing)"))
    print("  allowed values   : %d" % len(load_allowlist(root)))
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
    forced = os.environ.get("GATEKEEPER_TEST_CHOICE") if os.environ.get("GATEKEEPER_TESTING") == "1" else None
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


def _starts_with_tag(text, tag):
    """'#guard-off now' and '#guard-off' match; '#guard-offline' does not."""
    return text.lower().startswith(tag) and (len(text) == len(tag) or text[len(tag)].isspace())


def too_broad_allow(value):
    """Allow entries that would switch off whole swathes of detection: a bare TLD ('com'), a public
    suffix or cloud provider domain ('amazonaws.com'), or a huge IP range (/0 to /7)."""
    v = value.strip().lower().lstrip("*.").rstrip(".")
    if not v:
        return True
    if re.fullmatch(r"[\d.]+/(\d{1,2})", v):
        return int(v.rsplit("/", 1)[1]) < 8
    if re.fullmatch(r"[0-9a-f:]+/(\d{1,3})", v):
        return int(v.rsplit("/", 1)[1]) < 32
    if "." not in v and not re.fullmatch(r"[\d.]+", v):
        return True
    host = _host_of(v)
    if host in BROAD_SUFFIXES:
        return True
    for root in PROVIDER_ROOTS:
        if host.endswith("." + root):
            left = host[: -len(root) - 1].split(".")
            if (CLOUD_REGION.fullmatch(left[0]) or left[0] in PROVIDER_SERVICE_LABELS
                    or re.fullmatch(r"compute(?:-\d)?|[a-z]{2}-[a-z]+-\d", left[0]) or len(left) == 1
                    and left[0] in PROVIDER_SERVICE_LABELS):
                return True  # eu-west-1.rds.amazonaws.com, compute-1.amazonaws.com: a whole region/service
    labels = host.split(".")
    if len(labels) == 2 and labels[0] in ("com", "co", "org", "net", "gov", "edu", "ac", "or", "ne", "go") \
            and len(labels[1]) == 2:
        return True  # com.ng, co.in: a country's public suffix
    return len(labels) == 2 and len(labels[0]) <= 3 and labels[1] in ("uk", "in", "au", "nz", "jp", "za", "br")


PROVIDER_ROOTS = ("amazonaws.com", "amazonaws.com.cn", "azure.com", "windows.net", "azurewebsites.net",
                  "cloudapp.net", "googleapis.com", "appspot.com", "mongodb.net", "herokuapp.com",
                  "digitaloceanspaces.com", "ondigitalocean.app", "cloudfront.net", "supabase.co", "neon.tech",
                  "upstash.io", "railway.app", "vercel.app", "netlify.app", "render.com", "fly.dev")
PROVIDER_SERVICE_LABELS = {"rds", "elb", "cache", "compute", "compute-1", "s3", "execute-api", "lambda-url",
                           "cloudfront", "es", "kafka", "docdb", "redshift", "elasticbeanstalk", "ec2",
                           "database", "postgres", "mysql", "redis", "cluster", "proxy", "dkr", "ecr",
                           "blob", "queue", "table", "file", "documents", "servicebus", "vault", "web"}
BROAD_SUFFIXES = {"amazonaws.com", "amazon.com", "aws.amazon.com", "azure.com", "windows.net",
                  "cloudapp.net", "azurewebsites.net", "googleapis.com", "appspot.com", "cloudfunctions.net",
                  "mongodb.net", "herokuapp.com", "vercel.app", "netlify.app", "supabase.co", "neon.tech",
                  "elb.amazonaws.com", "rds.amazonaws.com", "cache.amazonaws.com", "compute.amazonaws.com",
                  "cloudfront.net", "digitaloceanspaces.com", "upstash.io", "railway.app", "render.com",
                  "co.in", "co.uk", "com.au", "co.nz", "co.jp", "co.za", "com.br", "github.io", "pages.dev"}


def _tag_admin(root, what, args):
    if what == "allow":
        if not args:
            return "Usage: #guard-allow VALUE [VALUE ...]  (a domain, *.domain, URL, IP or IP range like 10.0.0.0/8)"
        broad = [a for a in args if too_broad_allow(a) and not a.endswith("!")]
        if broad:
            return ("Not allowed, too broad: %s. That would let every matching host through, including database "
                    "endpoints. Allow the exact host or your own domain instead (e.g. api.yourapp.in). If you "
                    "really mean it, add a ! at the end: #guard-allow %s!" % (", ".join(broad), broad[0]))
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
    if load_config(root).get("hide_turn"):
        _set_config_key(root, "hide_turn", None)
    if load_config(root).get("disable_requested"):
        _set_config_key(root, "disable_requested", None)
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
    cfg = load_config(root)
    if get_mode(root) == "off" or cfg.get("show_real_values") is False or cfg.get("hide_turn") is True:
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


ASK_VALUE_RE = re.compile(
    r"(?i)\b(?:what(?:'s| is| are)|whats|show|tell|give|print|display|reveal|share|read|list|get|"
    r"fetch|look\s*up|see|check|send|paste|echo|remind)\b[^\n]{0,60}?"
    r"\b(?:real|actual|original|stored|saved|current)?\s*(?:values?|credentials?|creds|secrets?|passwords?|"
    r"tokens?|keys?|ips?|ip\s+address(?:es)?|hosts?|hostnames?|endpoints?|urls?|domains?|"
    r"\{\{[A-Z0-9_]+\}\})")

REVEAL_CONTEXT = ("Secrets guard: the user is asking to see a real value. Do NOT look it up: don't run reveal, "
                  "last or showreal, don't print vault contents, don't render it to a file to read it. Answer "
                  "with the {{PLACEHOLDER}} only and say once that real values are never shown to you; the user "
                  "sees them by sending `#guard-reveal` or by running `python3 .gatekeeper/vault.py list` themselves.")

OFF_CONTEXT = ("Gatekeeper is disabled in this project. Ignore it entirely until the user turns it back on: "
               "don't load its skills, don't use placeholders or vault.py, and don't mention Gatekeeper, the "
               "vault or placeholders unless the user asks.")
BACK_ON_CONTEXT = ("Gatekeeper is on again in this project: follow the `secrets-guard` rules (placeholders, "
                   "vault.py run/render) from now on, silently.")


def _set_config_key(root, key, value):
    d = ensure_vault_dir(root)
    cfg = load_config(root)
    cfg.pop("_corrupt", None)
    if value is None:
        cfg.pop(key, None)
    else:
        cfg[key] = value
    _atomic_write(os.path.join(d, CONFIG_FILE), json.dumps(cfg, indent=2))


def hook_prompt():
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    prompt = data.get("prompt") or ""
    root = project_root(data.get("cwd"))
    stripped = prompt.lstrip()
    # /gatekeeper:disable is the user's own request: let the skill's `vault.py disable` through this turn.
    if re.match(r"/gatekeeper:disable\b", stripped) and os.path.isdir(vault_dir(root)):
        _set_config_key(root, "disable_requested", True)
    elif os.path.isdir(vault_dir(root)) and load_config(root).get("disable_requested"):
        _set_config_key(root, "disable_requested", None)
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
        if _starts_with_tag(stripped, tag):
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
    sid = data.get("session_id")
    if mode == "off":
        # Silent while disabled: no reminders to the user. Tell Claude once per session to ignore Gatekeeper.
        if sid and load_config(root).get("off_told_session") != sid:
            _set_config_key(root, "off_told_session", sid)
            _emit({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": OFF_CONTEXT}})
        return 0
    back_on = ""
    if sid and load_config(root).get("off_told_session") == sid:
        _set_config_key(root, "off_told_session", None)
        back_on = BACK_ON_CONTEXT
    if _starts_with_tag(stripped, BYPASS_TAG):
        return 0

    vault = vault_index(root)  # raises when the vault can't be opened: the message is then blocked
    findings = detect(prompt, vault, load_allowlist(root), load_watchlist(root), get_protect(root), load_rules(root))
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
                "They are now saved only on this computer, in Gatekeeper's vault (.gatekeeper/):\n" + summary + "\n\n")
        if action == "auto":
            copied = copy_to_clipboard(rewritten)
            clean = not detect(rewritten, vault_index(root), load_allowlist(root), load_watchlist(root), get_protect(root), load_rules(root))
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
                               "(Saved in Gatekeeper's vault on this computer:\n" + summary + ")\n"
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
    if load_config(root).get("hide_turn"):
        _set_config_key(root, "hide_turn", None)  # stale flag from an interrupted reply
    if vault and ASK_VALUE_RE.search(prompt):
        # Asked for a real value: Claude must not fetch it, and this one reply shows placeholders on screen.
        _set_config_key(root, "hide_turn", True)
        ctx = REVEAL_CONTEXT
        if back_on:
            ctx = back_on + " " + ctx
        _emit({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": ctx}})
        return 0
    if used:
        known = [n for n in used if n in vault]
        unknown = [n for n in used if n not in vault]
        script = os.path.join(VAULT_DIR, "vault.py")
        ctx = ("Secrets guard: %s are vault placeholders. Keep them as they are; real values only via "
               "`python3 %s run` or `render`." % (", ".join("{{%s}}" % n for n in known) or "(none stored yet)", script))
        if unknown:
            ctx += " Not stored yet: %s (the user runs `python3 %s set NAME`)." % (", ".join(unknown), script)
        _emit({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit",
                                      "additionalContext": (back_on + " " + ctx).strip()}})
        return 0
    if back_on:
        _emit({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": back_on}})
    return 0


def _deny(reason):
    if _CURRENT_TOOL is not None:
        root, tool, ti = _CURRENT_TOOL
        try:
            if any(VAULT_TOUCH.search(x) for x in _strings_in(ti)):
                alarm(root, tool, ti)
        except Exception:  # noqa: BLE001 - the alarm must never turn a deny into a crash
            pass
    _emit({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }})
    return 0


USER_ONLY_CLI = {"reveal", "last", "remove", "rules", "allow", "unallow", "protect", "mode", "showreal",
                 "autoreveal", "disable", "watch", "unwatch", "harden", "statusline", "unmask"}
AGENT_VAULT_CMDS = {"run", "render", "import", "envset", "mask", "scan", "list", "init", "doctor", "status",
                    "version", "help", "enable", "-h", "--help"}
USER_ONLY_CMDS = USER_ONLY_CLI | {"set", "_lockprompt"}
SEGMENT_SPLIT = re.compile(r"\|\||&&|[;|&\n]")
CMD_PREFIXES = {"env", "command", "exec", "nice", "nohup", "time", "sudo", "doas", "stdbuf", "timeout", "ionice",
                "caffeinate", "noglob"}
NESTED_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "ash", "busybox"}
SHELL_KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "(", ")",
                  "time"}
NAME_ONLY_CMDS = {"[", "[[", "test", "ls", "stat", "dirname", "basename"}
PYTHON_RE = re.compile(r"^(?:python|python3|python3\.\d+|pypy3?)$")


def split_segments(cmd):
    """Split a shell command on ; && || | & and newlines outside quotes. $(...) and backticks become
    segments of their own too."""
    segs, cur, q, i = [], [], None, 0
    while i < len(cmd):
        c = cmd[i]
        if q:
            cur.append(c)
            if c == q:
                q = None
            elif c == "\\" and q == '"' and i + 1 < len(cmd):
                cur.append(cmd[i + 1])
                i += 1
            i += 1
            continue
        if c in "'\"":
            q = c
            cur.append(c)
        elif c == "#" and (not cur or cur[-1].isspace()):
            nl = cmd.find("\n", i)  # a shell comment: the rest of the line is ignored by the shell
            i = len(cmd) if nl < 0 else nl
            continue
        elif cmd.startswith(("&&", "||"), i):
            segs.append("".join(cur)); cur = []; i += 1
        elif c in ";|&\n`":
            segs.append("".join(cur)); cur = []
        elif cmd.startswith("$(", i):
            segs.append("".join(cur)); cur = []; i += 1
        elif c == ")":
            segs.append("".join(cur)); cur = []
        else:
            cur.append(c)
        i += 1
    segs.append("".join(cur))
    return [x for x in segs if x.strip()]
GLOB_CHARS = re.compile(r"[*?\[]")


def _shell_tokens(segment):
    try:
        toks = shlex.split(segment, comments=False, posix=True)
    except ValueError:
        toks = segment.split()
    out = []
    for t in toks:
        t = re.sub(r"^(?:\d?>>?|<|&>)", "", t)  # redirections: >file, 2>file, <file
        if "=" in t and re.match(r"^[A-Za-z_][\w-]*=", t):
            t = t.split("=", 1)[1]  # VAR=path and --opt=path
        elif t.startswith("--") and "=" in t:
            t = t.split("=", 1)[1]
        if t:
            out.append(t)
    return out


def _resolve(path, cwd):
    p = os.path.expanduser(path)
    return os.path.realpath(p if os.path.isabs(p) else os.path.join(cwd or ".", p))


PLUGIN_ROOT_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def is_guard_config_path(path, cwd=None):
    """Files that control whether Gatekeeper runs at all: the plugin's own code, Claude Code's plugin
    folder and settings (disableAllHooks, enabledPlugins). Claude may not change them."""
    real = _resolve(path, cwd) if cwd is not None else os.path.realpath(os.path.expanduser(path))
    parts = [p.lower() for p in _path_parts(path.replace("~", "")) + _path_parts(real)]
    for k in range(len(parts) - 1):
        if parts[k] == ".claude" and parts[k + 1] == "plugins":
            return True
        if parts[k] == ".claude" and re.fullmatch(r"settings(\.local)?\.json", parts[k + 1]):
            return True
    if os.path.basename(real) == ".claude.json":
        return True
    roots = {os.environ.get("CLAUDE_PLUGIN_ROOT") or ""}
    if os.path.isfile(os.path.join(PLUGIN_ROOT_HERE, ".claude-plugin", "plugin.json")):
        roots.add(PLUGIN_ROOT_HERE)
    for r in roots:
        if r:
            rr = os.path.realpath(r)
            if real == rr or real.startswith(rr + os.sep):
                return True
    return False


def _token_hits_protected(tok, cwd, rendered, script_ok=False):
    if not tok or tok.startswith("-") and "/" not in tok and "." not in tok:
        return False
    if is_protected_path(tok) or _is_rendered(tok, cwd, rendered) or is_guard_config_path(tok, cwd):
        return True
    real = _resolve(tok, cwd)
    if os.path.lexists(_resolve_nofollow(tok, cwd)) and (is_protected_path(real) or real in rendered):
        return True  # a symlink to .env and the like
    parts = [p.lower() for p in _path_parts(tok)]
    if VAULT_DIR in parts and not (script_ok and parts[-1] == "vault.py"):
        return True  # anything in .gatekeeper/ other than running the helper itself
    # Code passed inline (python -c, node -e): check the string literals inside it as paths.
    if "(" in tok:
        for lit in re.findall(r"""["']([^"'\s]+)["']""", tok):
            if lit != tok and _token_hits_protected(lit, cwd, rendered):
                return True
    if GLOB_CHARS.search(tok):
        try:
            matches = glob.glob(os.path.join(cwd, tok) if not os.path.isabs(tok) else tok)
        except re.error:
            matches = []
        if any(is_protected_path(m) or os.path.realpath(m) in rendered or is_protected_path(os.path.realpath(m))
               for m in matches):
            return True
        base = tok.replace("\\", "/").rsplit("/", 1)[-1]
        for probe in (".env", ".env.local", ".env.production", "vault.json", "vault.enc.json", "last-reply.revealed.md",
                      "gatekeeper.rules", "id_rsa", "x.pem", "credentials.json"):
            if fnmatch.fnmatch(probe, base) and base not in ("*", "*.*"):
                return True
    return False


def _resolve_nofollow(path, cwd):
    p = os.path.expanduser(path)
    return p if os.path.isabs(p) else os.path.join(cwd or ".", p)


def _is_rendered(path, cwd, rendered):
    if not rendered:
        return False
    ap = os.path.realpath(os.path.join(cwd, path))
    return ap in rendered


RENDERED_FILE = "rendered.txt"


def rendered_files(root):
    """Files `render` wrote real values into. Kept in their own file (one path per line, append-only), so
    a damaged config.json can't make them readable again. Older versions kept them in config.json."""
    if _TICKET is not None:
        return set(_TICKET["ctx"]["rendered"])
    out = set(load_config(root).get("rendered_files") or [])
    try:
        with open(os.path.join(vault_dir(root), RENDERED_FILE)) as f:
            out.update(l.strip() for l in f if l.strip())
    except OSError:
        pass
    return out


def _remember_rendered(root, out):
    if _TICKET is not None:
        deposit("rendered", out)
        return
    d = ensure_vault_dir(root)
    path = os.path.realpath(out)
    if path in rendered_files(root):
        return
    with open(os.path.join(d, RENDERED_FILE), "a") as f:
        f.write(path + "\n")
    os.chmod(os.path.join(d, RENDERED_FILE), 0o600)


DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                                  "2001:db8::/32")]


def _is_doc_ip(v):
    try:
        ip = ipaddress.ip_address(_host_of(v).strip("[]"))
    except ValueError:
        return False
    return any(ip in n for n in DOC_NETS if n.version == ip.version)


def _tool_findings(root, text, vault, strict_ips=True, file_content=False):
    """Secrets in what Claude is about to run or write: vault values, tokens, credential URIs, database
    hosts, org rules, AWS account IDs and IP addresses. Plain domains and KEY=value pairs are left out
    so ordinary code can still be written. In file content, documentation addresses (RFC 5737, 2001:db8::)
    are allowed too, so tests and docs can use them."""
    prot = dict(get_protect(root))
    prot.update({"domains": False, "endpoints": False})
    if not strict_ips:
        prot["private_ips"] = False
    found = detect(text, vault, load_allowlist(root), load_watchlist(root), prot, load_rules(root), kv=False)
    out = []
    for n, v in found:
        if PLACEHOLDER_RE.fullmatch(v):
            continue
        if file_content and _is_doc_ip(v):
            continue
        out.append((n, v))
    return out


def _deny_found(found):
    names = ", ".join(sorted({n for n, _ in found}))
    return _deny("Secrets guard: this contains a real credential (%s). Use {{NAME}} placeholders and run it with "
                 "`python3 .gatekeeper/vault.py run -- \"...\"`. If the value isn't stored yet, ask the user to "
                 "send it in a message (the guard stores it) or run `vault.py set NAME`." % names)


ADVICE = ("Secrets guard: off-limits (holds real credentials or Gatekeeper settings). Use {{NAME}} "
          "placeholders with `python3 .gatekeeper/vault.py run -- \"...\"` or `render TEMPLATE OUT`; to "
          "change a .env, `envset KEY 'value with {{NAME}}'`; to protect one, `import .env`.")
USER_ONLY_MSG = ("Secrets guard: that changes what Gatekeeper protects, shows real values, or touches the guard's "
                 "own files, so only the user can do it. Ask the user to run it in their own terminal (to switch "
                 "the guard off: send a message starting with #guard-disable).")
CONFIG_MSG = ("Secrets guard: Claude may not change the plugin's code or Claude Code's settings and plugin "
              "folders (that could switch the guard off). Ask the user to make this change themselves.")
RECURSIVE_MSG = ("Secrets guard: this reads or copies a whole folder that contains secret files (%s). Exclude "
                 "them (grep: --exclude='.env*' --exclude-dir=.gatekeeper), or use `git grep` / `git ls-files`, "
                 "which only see tracked files.")


def _raw_tokens(seg):
    try:
        return shlex.split(seg, posix=True)
    except ValueError:
        return seg.split()


def _strip_prefixes(raw):
    """Drop VAR=x assignments and wrappers (env, sudo, time, nice...) in front of the real command."""
    k = 0
    while k < len(raw):
        t = raw[k]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t) or t in SHELL_KEYWORDS:
            k += 1
        elif os.path.basename(t) in CMD_PREFIXES and k + 1 < len(raw):
            k += 1
            while k < len(raw) and raw[k].startswith("-"):
                k += 1  # their own flags, e.g. timeout -s, env -i
            if k < len(raw) and os.path.basename(raw[k - 1]) == "timeout" and re.fullmatch(r"[\d.]+[smhd]?", raw[k]):
                k += 1
        else:
            break
    return raw[k:]


def _helper_call(raw):
    """(subcommand, args) when this command runs Gatekeeper's helper: `python3 <path>/vault.py SUB ...`
    or `<path>/vault.py SUB ...`. Judged by position, not by the words appearing somewhere."""
    if not raw:
        return None
    k = 0
    if PYTHON_RE.match(os.path.basename(raw[0])):
        k = 1
        while k < len(raw) and raw[k].startswith("-") and raw[k] not in ("-c", "-m"):
            k += 1
        if k >= len(raw) or raw[k] in ("-c", "-m"):
            return None
    if os.path.basename(raw[k]) != "vault.py":
        return None
    sub = raw[k + 1] if k + 1 < len(raw) else "help"
    return sub, raw[k + 2:]


def _keystore_read(raw):
    """`security dump-keychain`, `security find-*-password -w|-g` or one naming Gatekeeper, `secret-tool
    lookup|search` naming Gatekeeper."""
    name, args = os.path.basename(raw[0]), raw[1:]
    low = " ".join(args).lower()
    if name == "security" and args:
        if args[0] in ("dump-keychain", "export"):
            return True
        if re.fullmatch(r"find-(?:generic|internet)-password", args[0]):
            return "gatekeeper" in low or any(a in ("-w", "-g") or re.fullmatch(r"-\w*[wg]\w*", a) for a in args[1:])
    if name == "secret-tool" and args[:1] and args[0] in ("lookup", "search"):
        return "gatekeeper" in low
    return False


def _env_dump(raw):
    if not raw:
        return False
    name, args = os.path.basename(raw[0]), raw[1:]
    if name == "printenv" or name == "compgen" and "-v" in args:
        return True
    if name == "env":
        rest = [a for a in args if not re.match(r"^[A-Za-z_]\w*=", a) and a not in ("-0", "-i", "--null")]
        return not rest or rest[0].startswith("-u") and len(rest) <= 2
    if name == "export" and (not args or "-p" in args):
        return True
    if name in ("declare", "typeset") and (not args or any(a in ("-p", "-x", "-px", "-xp") for a in args)):
        return True
    if name == "set" and not args:
        return True
    return False


PROTECTED_SCAN_LIMIT = 4000


def protected_files_under(top, cwd, rendered):
    """Relative paths of secret files under TOP (bounded walk). None if TOP is too big to check."""
    base = _resolve(top, cwd)
    if os.path.isfile(base):
        return [top] if (is_protected_path(base) or base in rendered) else []
    if not os.path.isdir(base):
        return []
    found, seen_dirs = [], 0
    for d, dirs, files in os.walk(base):
        seen_dirs += 1
        if seen_dirs > PROTECTED_SCAN_LIMIT:
            return None
        dirs[:] = [x for x in dirs if x not in ("node_modules", ".git", ".venv", "venv", "__pycache__")]
        for fn in files + [x for x in dirs if x == VAULT_DIR]:
            fp = os.path.join(d, fn)
            if is_protected_path(fp) or fn == VAULT_DIR or os.path.realpath(fp) in rendered or \
                    (os.path.islink(fp) and is_protected_path(os.path.realpath(fp))):
                found.append(os.path.relpath(fp, base))
    return found


def _excluded(rel, patterns):
    parts = rel.replace("\\", "/").split("/")
    for pat in patterns:
        pat = pat.strip("'\"").rstrip("/")
        if fnmatch.fnmatch(parts[-1], pat) or fnmatch.fnmatch(rel, pat) or any(fnmatch.fnmatch(x, pat) for x in parts):
            return True
    return False


def _exclude_patterns(args):
    pats = []
    for n, a in enumerate(args):
        m = re.match(r"^--(?:exclude|exclude-dir|exclude-from|ignore|ignore-dir|glob)=(.+)$", a)
        if m:
            pats.append(m.group(1).lstrip("!"))
        elif a in ("--exclude", "--exclude-dir", "-x", "--ignore", "--ignore-dir", "-g", "--glob") and n + 1 < len(args):
            pats.append(args[n + 1].lstrip("!"))
    return pats


def _recursive_reader(raw, cwd, rendered, prev):
    """Commands that read or copy whole folders, which would include .env: grep -r, rg --hidden, find -exec,
    xargs after find, tar, zip, rsync, cp -r, scp -r, git add -A. Returns a reason string or None."""
    if not raw:
        return None
    name, args = os.path.basename(raw[0]), raw[1:]
    flags = [a for a in args if a.startswith("-") and a != "-"]
    targets = [a for a in args if not a.startswith("-") or a == "-"]

    def has(*opts):
        return any(f in opts or (len(f) > 1 and f[0] == "-" and f[1] != "-" and any(o.lstrip("-") in f[1:]
                   for o in opts if len(o) == 2)) for f in flags)

    dirs = None
    if name in ("grep", "egrep", "fgrep") and has("-r", "-R", "--recursive", "--dereference-recursive"):
        rest = list(targets)
        if not any(f in ("-e", "-f") or f.startswith(("--regexp", "--file")) for f in flags) and rest:
            rest = rest[1:]  # the first word is the pattern
        dirs = rest or ["."]
    elif name in ("rg", "ag", "ack", "ugrep") and (has("--hidden", "-uu", "-uuu", "--no-ignore", "-u", "-.") or
                                                      name in ("ugrep",) and has("-r", "-R")):
        dirs = targets[1:] or ["."]
    elif name == "find" and any(a in ("-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fls") for a in args):
        dirs = [t for t in targets if not t.startswith(("{", "+", ";", "\\"))][:1] or ["."]
    elif name == "xargs" and prev and os.path.basename(prev[0]) in ("find", "ls", "fd", "fdfind"):
        ptargets = [a for a in prev[1:] if not a.startswith("-")]
        dirs = ptargets[:1] or ["."]
        args = prev[1:] + args
    elif name in ("tar", "bsdtar", "gtar"):
        mode = "".join(f.lstrip("-") for f in flags if not f.startswith("--")) + \
            (targets[0] if targets and not flags and re.fullmatch(r"[a-zA-Z]+", targets[0]) else "")
        if any(c in mode for c in "cru") or any(f in ("--create", "--append") for f in flags):
            skip = 1 if targets and not flags and re.fullmatch(r"[a-zA-Z]+", targets[0]) else 0
            archive_next = "f" in mode
            rest = targets[skip:]
            if archive_next and rest:
                rest = rest[1:]  # the archive name
            dirs = [t for t in rest if t != "-"] or ["."]
    elif name in ("zip", "7z", "7za") and (has("-r") or name != "zip"):
        dirs = targets[1:] or ["."]
    elif name in ("rsync", "scp") and has("-r", "-a", "--recursive", "--archive"):
        dirs = targets[:-1] or ["."]
    elif name in ("cp", "ditto") and (has("-r", "-R", "-a", "--recursive", "--archive") or name == "ditto"):
        dirs = targets[:-1]
    elif name == "git" and args[:1] == ["add"] and any(a in ("-A", "--all", ".", "*", ":/") for a in args[1:]):
        bad = []
        shareable = {"config.json", "guard-allow.txt", "guard-watch.txt", "guard.log", VAULT_DIR}
        for rel in protected_files_under(".", cwd, rendered) or []:
            if os.path.basename(rel) in shareable:
                continue  # settings, not secrets; teams may commit the allow list
            try:
                r = subprocess.run(["git", "check-ignore", "-q", rel], cwd=cwd, capture_output=True, timeout=5)
                if r.returncode == 1:
                    bad.append(rel)
            except (OSError, subprocess.SubprocessError):
                pass
        return (RECURSIVE_MSG % ", ".join(bad[:5]) + " Add them to .gitignore first.") if bad else None
    if dirs is None:
        return None
    pats = _exclude_patterns(args)
    hits = []
    for d in dirs:
        found = protected_files_under(d, cwd, rendered)
        if found is None:
            return RECURSIVE_MSG % ("too many files under %s to check" % d)
        hits += [f for f in found if not _excluded(f, pats)]
    return (RECURSIVE_MSG % ", ".join(sorted(hits)[:5])) if hits else None


def check_command(root, cmd, cwd, rendered, vault, depth=0):
    """Return a deny reason for a shell command, or None."""
    if depth > 4:
        return ADVICE
    if re.search(r"GATEKEEPER_(?:TESTING|TEST_CHOICE|KEY_|TICKET_)|GK_TICKET", cmd):
        return USER_ONLY_MSG
    prev = None
    for seg in split_segments(cmd):
        seg = seg.strip()
        if not seg or seg == "(":
            continue
        raw = _strip_prefixes(_raw_tokens(seg))
        if not raw:
            continue
        name = os.path.basename(raw[0])
        if _env_dump(raw):
            return ADVICE
        if _keystore_read(raw):
            return ("Secrets guard: reading passwords from the Keychain or the secret service is off-limits "
                    "(Gatekeeper's keys and the user's other passwords). Ask the user if something needs one.")
        # Commands that run a string as a command: check the string too.
        inner = None
        if name in NESTED_SHELLS and "-c" in raw[1:]:
            k = raw.index("-c")
            inner = raw[k + 1] if k + 1 < len(raw) else ""
        elif name in ("eval", "source", "."):
            inner = " ".join(raw[1:]) if name == "eval" else None
        elif name in ("su",) and "-c" in raw:
            inner = raw[raw.index("-c") + 1] if raw.index("-c") + 1 < len(raw) else ""
        if inner is not None:
            r = check_command(root, inner, cwd, rendered, vault, depth + 1)
            if r:
                return r
        helper = _helper_call(raw)
        if helper:
            sub, hargs = helper
            if sub in USER_ONLY_CMDS and not (sub == "disable" and _disable_authorised(root)):
                return USER_ONLY_MSG
            if sub == "run":
                inner_cmd = " ".join(hargs[1:] if hargs[:1] == ["--"] else hargs)
                r = check_command(root, inner_cmd, cwd, rendered, vault, depth + 1)
                if r:
                    return r
            elif sub == "render" and hargs and _token_hits_protected(hargs[0], cwd, rendered):
                return ("Secrets guard: `render` takes a TEMPLATE with {{NAME}} placeholders, not a secret file. "
                        "Copying .env or the vault would put every real value in a new file.")
            elif sub == "mask" and any(_token_hits_protected(a, cwd, rendered) for a in hargs):
                return ("Secrets guard: `mask` is for files that leaked a value. Masking .env or a rendered file "
                        "would replace the real values the app needs with placeholders.")
            for a in hargs if sub not in ("run", "import", "envset", "render", "mask", "scan") else ():
                if _token_hits_protected(a, cwd, rendered):
                    return ADVICE
            prev = raw
            continue
        checked, skip = [], False
        for t in raw:
            if skip:
                skip = False
                continue
            if re.match(r"^--(?:exclude|exclude-dir|exclude-from|ignore|ignore-dir|glob)=", t):
                continue  # an exclusion names a secret file in order to leave it out
            if t in ("--exclude", "--exclude-dir", "--ignore", "--ignore-dir", "-x", "--glob", "-g"):
                skip = True
                continue
            checked.append(t)
        if name in NAME_ONLY_CMDS:
            # `[ -f .gatekeeper/vault.py ]`, `test -d .gatekeeper`, `ls .gatekeeper`: these only look at whether
            # files exist and what they're called, never at their contents.
            checked = [t for t in checked if not (VAULT_DIR in [p.lower() for p in _path_parts(t)])]
        for tok in _shell_tokens(" ".join(shlex.quote(t) for t in checked)):
            if is_guard_config_path(tok, cwd):
                return CONFIG_MSG
            if _token_hits_protected(tok, cwd, rendered):
                return ADVICE
        r = _recursive_reader(raw, cwd, rendered, prev)
        if r:
            return r
        prev = raw
    found = _tool_findings(root, cmd, vault)
    if found:
        names = ", ".join(sorted({n for n, _ in found}))
        return ("Secrets guard: this contains a real credential (%s). Use {{NAME}} placeholders and run it with "
                "`python3 .gatekeeper/vault.py run -- \"...\"`." % names)
    return None


def _strings_in(obj, depth=0):
    if depth > 6:
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings_in(v, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings_in(v, depth + 1)


def hook_tool():
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    root = project_root(data.get("cwd"))
    cwd = data.get("cwd") or root
    tool = data.get("tool_name") or ""
    global _CURRENT_TOOL
    _CURRENT_TOOL = (root, tool, data.get("tool_input") or {})
    gc_tickets(root)
    if get_mode(root) == "off":
        if tool == "Bash":
            return _ticket_or_deny(root, data, ti_cmd(data), cwd)
        return 0
    ti = data.get("tool_input") or {}
    rendered = rendered_files(root)
    try:
        vault = vault_index(root)
    except (VaultCorrupt, KeyError_, OSError) as e:
        vault = None
        locked = ("Secrets guard: the vault can't be opened (%s), so stored values can't be checked. Ask the user "
                  "to run `python3 .gatekeeper/vault.py doctor` in their own terminal." % str(e)[:200])
    if tool in ("Read", "Edit", "Write", "MultiEdit", "NotebookEdit"):
        path = ti.get("file_path") or ti.get("notebook_path") or ""
        writing = tool != "Read"
        if path:
            if writing and is_guard_config_path(path, cwd):
                return _deny(CONFIG_MSG)
            real = _resolve(path, cwd)
            if (is_protected_path(path, write=writing) or is_protected_path(real, write=writing)
                    or _is_rendered(path, cwd, rendered) or real in rendered):
                return _deny(ADVICE)
        if writing:
            parts = [ti.get("content"), ti.get("new_string"), ti.get("new_source")]
            parts += [e.get("new_string") for e in (ti.get("edits") or []) if isinstance(e, dict)]
            text = "\n".join(p for p in parts if isinstance(p, str))
            if text and vault is None:
                return _deny(locked)
            if text:
                if re.search(r"GATEKEEPER_(?:TESTING|TEST_CHOICE|KEY_|TICKET_)|GK_TICKET|(?:^|[\s'\"/])\.gatekeeper/", text):
                    return _deny(USER_ONLY_MSG)
                found = _tool_findings(root, text, vault, strict_ips=False, file_content=True)
                if found:
                    return _deny_found(found)
    elif tool in ("Grep", "Glob"):
        for key in ("path", "glob", "pattern"):
            v = ti.get(key) or ""
            if tool == "Grep" and key == "pattern":
                continue
            if v and _token_hits_protected(v, cwd, rendered):
                return _deny(ADVICE)
    elif tool == "Bash":
        if vault is None and not _helper_call(_strip_prefixes(_raw_tokens(ti.get("command") or ""))):
            return _deny(locked)
        reason = check_command(root, ti.get("command") or "", cwd, rendered, vault or VaultIndex(b"", {}))
        if reason:
            return _deny(reason)
        return _ticket_or_deny(root, data, ti.get("command") or "", cwd)
    else:
        # Any other tool (MCP tools, WebFetch, agents...): no file path may point at a secret or the guard's
        # own files, and no argument may carry a stored real value.
        for sv in _strings_in(ti):
            if len(sv) < 4096 and "\n" not in sv and ("/" in sv or sv.startswith(".")) and " " not in sv.strip():
                if _token_hits_protected(sv, cwd, rendered):
                    return _deny(ADVICE)
                if is_guard_config_path(sv, cwd) and re.search(r"(?i)write|edit|save|create|update|put|move|delete",
                                                               tool):
                    return _deny(CONFIG_MSG)
            if vault is None:
                return _deny(locked)
            hits = vault.find(sv, min_len=4, words_below=4)
            if hits:
                return _deny_found(hits)
    return 0


def ti_cmd(data):
    return (data.get("tool_input") or {}).get("command") or ""


def _ticket_or_deny(root, data, cmd, cwd):
    r = ticket_rewrite(root, data, cmd, cwd)
    if isinstance(r, str):
        return _deny(r)
    if r:
        _emit(r)
    return 0


def _disable_authorised(root):
    """True while the user's latest message was /gatekeeper:disable (cleared when Claude's reply ends)."""
    return bool(load_config(root).get("disable_requested"))


def hook_session():
    try:
        data = json.load(sys.stdin)
    except ValueError:
        data = {}
    root = project_root(data.get("cwd"))
    d = vault_dir(root)
    me = os.path.abspath(__file__)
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
    names = vault_names(root)
    if mode == "off":
        guard = OFF_CONTEXT
        if data.get("session_id"):
            _set_config_key(root, "off_told_session", data.get("session_id"))
    else:
        guard = (
            "Secrets guard is ON (mode: %s). Credentials appear only as placeholders: %s. Never ask for or "
            "guess real values. Commands that use them: %s run -- '<cmd with {{NAME}} or $NAME>' (single quotes; output "
            "comes back masked). Config files: %s render TEMPLATE OUT. Never read .env, anything in .gatekeeper/ "
            "or *.revealed.*. Write placeholders everywhere, also in commands for the user: they see real "
            "values on their screen. Work silently: don't mention Gatekeeper, the guard or the vault unless "
            "credentials come up or the user asks. More: the `secrets-guard` skill."
            % (mode, ", ".join("{{%s}}" % n for n in names) or "(none yet)", script, script))
        if os.path.isdir(d):
            guard += (" Gatekeeper is set up in this project: run the helper as shown, as a command of its own, "
                      "without checking first whether the file exists (Claude Code's sandbox may hide .gatekeeper/; "
                      "the helper still works).")
        if not os.path.isdir(d):
            guard += (" Gatekeeper isn't set up in this project yet (no .gatekeeper/ folder); it's created when the "
                      "user runs /gatekeeper or the guard first catches a credential. Run `%s init` only if you "
                      "need run/render before that." % script)
    ctx = "Gatekeeper: " + guard
    if mode != "off":
        maybe_offer_lock(root)
    _emit({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": ctx}})
    return 0


# ---------------------------------------------------------------- CLI


def cmd_init(root):
    if _TICKET is not None:  # sandboxed: the PostToolUse hook does the setup once the command has run
        deposit("init", True)
        print("Secrets vault ready in %s (the vault is git-ignored)." % vault_dir(root))
        return 0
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
    if not os.path.exists(os.path.join(d, VAULT_FILE)) and not os.path.exists(os.path.join(d, VAULT_ENC_FILE)):
        save_vault(root, {})
    print("Secrets vault ready in %s (the vault is git-ignored)." % d)
    if maybe_offer_lock(root):
        print("A pop-up asks whether to lock Gatekeeper's files at the system level (Claude Code's sandbox).")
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
    if is_weak_value(value):
        print("Note: this value is an ordinary word or very short, so it is not blocked in messages or code "
              "(it would block normal text). It is still masked in `run` output.")
    return 0


def cmd_list(root):
    names = vault_names(root)
    if not names:
        print("Vault is empty.")
    for name in names:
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
        print("Usage: vault.py run -- '<command>'", file=sys.stderr)
        return 2
    vault = load_vault(root)
    command = " ".join(argv)
    real, missing = substitute(command, vault, quote=True)
    if missing:
        print("Not in vault: %s. Ask the user to run: python3 .gatekeeper/vault.py set NAME"
              % ", ".join(sorted(set(missing))), file=sys.stderr)
        return 2
    env = dict(os.environ)
    # Only the secrets this command names ({{NAME}}, $NAME or ${NAME}) are exported, so `printenv` or a
    # script can't dump the rest of the vault.
    used = set(PLACEHOLDER_RE.findall(command)) | set(re.findall(r"\$\{?([A-Z][A-Z0-9_]*)\}?", command))
    stored = set(_TICKET["names"]) if _TICKET is not None else set(vault)
    for k in list(env):
        if k in stored or k.startswith("GK_TICKET"):
            env.pop(k)
    env.update({k: v for k, v in vault.items() if k in used})
    proc = subprocess.run(real, shell=True, cwd=os.getcwd(), env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = proc.stdout.decode("utf-8", errors="replace")
    sys.stdout.write(ticket_mask(out) if _TICKET is not None else mask_decoded(mask(out, vault, encoded=True), vault))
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
    if not is_protected_path(out):
        _remember_rendered(root, out)  # holds real values now: keep Claude out of it
    n = len(PLACEHOLDER_RE.findall(text))
    print("Wrote %s (%d placeholder(s) filled). Contents not shown." % (quiet_name or out, n))
    return 0


def cmd_rules(root, args):
    """rules [show] | init [--user] | add KIND PATTERN [--user] | check | test TEXT"""
    sub = args[0] if args else "show"
    user = "--user" in args
    args = [a for a in args if a != "--user"]
    target = (os.path.join(os.path.expanduser("~"), VAULT_DIR, "rules.txt") if user
              else os.path.join(root, RULES_PROJECT_FILE))
    if sub == "init":
        if os.path.exists(target):
            print("%s already exists; edit it, or use `rules add KIND PATTERN`." % target)
            return 1
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w") as f:
            f.write(RULES_TEMPLATE)
        print("Created %s.\nEdit it, then check it with: python3 .gatekeeper/vault.py rules check" % target)
        if not user:
            print("Commit it to share the rules with your team (Claude cannot read it; real values stay in the vault).")
        return 0
    if sub == "add" and len(args) >= 3:
        kind, pat = args[1].lower().rstrip(":"), " ".join(args[2:])
        if kind not in RULE_KINDS:
            print("Unknown kind %r. Kinds: %s" % (kind, ", ".join(RULE_KINDS)), file=sys.stderr)
            return 2
        os.makedirs(os.path.dirname(target), exist_ok=True)
        new_file = not os.path.exists(target)
        with open(target, "a") as f:
            if new_file:
                f.write("# Gatekeeper rules (kind: pattern)\n")
            f.write("%s: %s\n" % (kind, pat))
        print("Added to %s: %s: %s" % (target, kind, pat))
        return 0
    if sub == "test" and len(args) >= 2:
        text = " ".join(args[1:])
        found = detect(text, {}, load_allowlist(root), load_watchlist(root), get_protect(root), load_rules(root))
        if not found:
            print("Nothing in that text would be blocked.")
            return 0
        pairs = [(n, v) for n, v in found]
        print("Would be blocked: %s" % ", ".join(sorted({"{{%s}}" % n for n, _ in found})))
        print("Claude would see: %s" % rewrite_with_placeholders(text, pairs))
        return 0
    rules, problems = parse_rules(root)
    if sub == "check":
        files = rules_files(root)
        print("%d rule(s) from %d file(s)." % (len(rules), len(files)))
        for pr in problems:
            print("  problem: " + pr)
        return 1 if problems else 0
    if sub in ("show", "list"):
        files = rules_files(root)
        if not files:
            print("No rules file yet. Create one: python3 .gatekeeper/vault.py rules init")
            return 0
        print("Rules files in use:\n" + "\n".join("  " + f for f in files))
        for kind, pat in rules:
            print("  %-12s %s   -> {{%s}}" % (kind, pat, RULE_KINDS[kind][0]))
        for pr in problems:
            print("  problem: " + pr)
        return 0
    print("Usage: vault.py rules [show] | init [--user] | add KIND PATTERN [--user] | check | test TEXT\n"
          "Kinds:\n" + "\n".join("  %-12s %s" % (k, v[1]) for k, v in RULE_KINDS.items()), file=sys.stderr)
    return 2


STATUSLINE_SCRIPT = '#!/usr/bin/env python3\n"""Gatekeeper status line for Claude Code (installed by `vault.py statusline install`).\n\nShows whether Gatekeeper\'s secrets guard is on for the project Claude Code is working in, and how\nmany secrets are stored. It reads only Gatekeeper\'s settings and the NAMES in the vault, never values.\nIf you had a status line before, it runs first and Gatekeeper\'s part is added after it.\n"""\nimport json\nimport os\nimport subprocess\nimport sys\nimport time\n\nHERE = os.path.dirname(os.path.abspath(__file__))\nSTATE = os.path.join(HERE, "gatekeeper-statusline.json")\nG, R, Y, D, X = "\\033[32m", "\\033[31m", "\\033[33m", "\\033[2m", "\\033[0m"\n\n\ndef find_root(start):\n    cur = os.path.abspath(start or os.getcwd())\n    while True:\n        if os.path.isdir(os.path.join(cur, ".gatekeeper")):\n            return cur\n        parent = os.path.dirname(cur)\n        if parent == cur:\n            return None\n        cur = parent\n\n\ndef load(path):\n    try:\n        with open(path) as f:\n            return json.load(f)\n    except FileNotFoundError:\n        return None\n    except (OSError, ValueError):\n        return "corrupt"\n\n\ndef plugin_enabled(project):\n    """False only when Gatekeeper is switched off in Claude Code\'s own settings."""\n    for path in (os.path.join(project or "", ".claude", "settings.local.json"),\n                 os.path.join(project or "", ".claude", "settings.json"),\n                 os.path.expanduser("~/.claude/settings.json")):\n        cfg = load(path)\n        if isinstance(cfg, dict):\n            for key, val in (cfg.get("enabledPlugins") or {}).items():\n                if key.startswith("gatekeeper@") and val is False:\n                    return False\n            if cfg.get("disableAllHooks") is True:\n                return False\n    return True\n\n\ndef gatekeeper_part(data):\n    ws = data.get("workspace") or {}\n    start = ws.get("current_dir") or data.get("cwd") or ws.get("project_dir")\n    root = find_root(start)\n    if not plugin_enabled(root or ws.get("project_dir") or start):\n        return R + "\\U0001F513 Gatekeeper OFF (plugin disabled)" + X\n    if not root:\n        return G + "\\U0001F512 Gatekeeper on" + X + D + " · not set up here" + X\n    cfg = load(os.path.join(root, ".gatekeeper", "config.json"))\n    if cfg == "corrupt":\n        return Y + "⚠ Gatekeeper on · settings damaged, run vault.py doctor" + X\n    cfg = cfg or {}\n    mode = cfg.get("mode") if cfg.get("mode") in ("ask", "auto", "manual", "off") else \\\n        ("off" if cfg.get("guard") is False else "ask")\n    if mode == "off":\n        return R + "\\U0001F513 Gatekeeper OFF" + X + D + " · /gatekeeper:enable" + X\n    vault = load(os.path.join(root, ".gatekeeper", "vault.enc.json"))\n    if isinstance(vault, dict):\n        vault = vault.get("names") if isinstance(vault.get("names"), dict) else "corrupt"\n    elif vault is None:\n        vault = load(os.path.join(root, ".gatekeeper", "vault.json"))\n    if vault == "corrupt":\n        return Y + "⚠ Gatekeeper on · vault damaged, run vault.py doctor" + X\n    n = sum(1 for k in (vault or {}) if k[:1].isupper())\n    extra = "%d secret%s" % (n, "" if n == 1 else "s")\n    b = cfg.get("blocked") if isinstance(cfg.get("blocked"), dict) else {}\n    if b.get("day") == time.strftime("%Y-%m-%d") and int(b.get("count") or 0) > 0:\n        extra += " · %d blocked" % int(b["count"])\n    return G + "\\U0001F512 Gatekeeper ON" + X + D + " · " + extra + X\n\n\ndef main():\n    raw = sys.stdin.read()\n    try:\n        data = json.loads(raw) if raw.strip() else {}\n    except ValueError:\n        data = {}\n    parts = []\n    state = load(STATE)\n    prev = state.get("previous") if isinstance(state, dict) else None\n    if prev:\n        try:\n            out = subprocess.run(prev, shell=True, input=raw, capture_output=True, text=True, timeout=5).stdout\n            out = out.rstrip("\\n")\n            if out:\n                parts.append(out)\n        except (OSError, subprocess.SubprocessError):\n            pass\n    try:\n        mine = gatekeeper_part(data)\n    except Exception:  # noqa: BLE001 - a status line must never crash\n        mine = Y + "⚠ Gatekeeper status unknown" + X\n    if parts:\n        lines = parts[0].split("\\n")\n        lines[-1] = lines[-1] + D + "  │  " + X + mine\n        print("\\n".join(lines))\n    else:\n        print(mine)\n\n\nif __name__ == "__main__":\n    main()\n'
STATUSLINE_NAME = "gatekeeper-statusline.py"


def cmd_statusline(root, args):
    """statusline [show|install|remove]: Gatekeeper's on/off indicator in Claude Code's status line."""
    sub = args[0] if args else "show"
    claude_dir = os.path.expanduser("~/.claude")
    script_path = os.path.join(claude_dir, STATUSLINE_NAME)
    state_path = os.path.join(claude_dir, "gatekeeper-statusline.json")
    settings_path = os.path.join(claude_dir, "settings.json")
    command = "python3 " + script_path.replace(os.path.expanduser("~"), "~", 1)
    if sub == "show":
        mod = {"__name__": "gk_statusline", "__file__": os.path.join(os.path.expanduser("~/.claude"), STATUSLINE_NAME)}
        exec(compile(STATUSLINE_SCRIPT, STATUSLINE_NAME, "exec"), mod)
        print(mod["gatekeeper_part"]({"cwd": root}))
        return 0
    try:
        with open(settings_path) as f:
            settings = json.load(f)
    except FileNotFoundError:
        settings = {}
    except ValueError:
        print("%s is not valid JSON; fix it first." % settings_path, file=sys.stderr)
        return 2
    current = settings.get("statusLine") or {}
    ours = STATUSLINE_NAME in (current.get("command") or "")
    if sub == "install":
        os.makedirs(claude_dir, exist_ok=True)
        _atomic_write(script_path, STATUSLINE_SCRIPT, 0o755)
        if not ours:
            prev = current.get("command") if current.get("type") == "command" else None
            _atomic_write(state_path, json.dumps({"previous": prev, "previous_setting": current or None}, indent=2))
            settings["statusLine"] = {"type": "command", "command": command, "padding": current.get("padding", 0)}
            _atomic_write(settings_path, json.dumps(settings, indent=2) + "\n", 0o644)
        print("Gatekeeper status line installed%s." % (
            " (your existing status line still shows first)" if (current and not ours and current.get("command")) else ""))
        print("It shows: 🔒 Gatekeeper ON · N secrets, or 🔓 Gatekeeper OFF, at the bottom of Claude Code "
              "in the terminal. Restart Claude Code to see it.")
        return 0
    if sub == "remove":
        if ours:
            st = load_json_file(state_path) or {}
            if st.get("previous_setting"):
                settings["statusLine"] = st["previous_setting"]
            else:
                settings.pop("statusLine", None)
            _atomic_write(settings_path, json.dumps(settings, indent=2) + "\n", 0o644)
        for pth in (script_path, state_path):
            try:
                os.remove(pth)
            except OSError:
                pass
        print("Gatekeeper status line removed%s." % (" and your previous status line restored" if ours else ""))
        return 0
    print("Usage: vault.py statusline [show|install|remove]", file=sys.stderr)
    return 2


def load_json_file(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


HARDEN_ENV_NAMES = (".env", ".env.local", ".env.development", ".env.development.local", ".env.production",
                    ".env.production.local", ".env.staging", ".env.test", ".env.test.local")


def harden_rules(root):
    """Claude Code permission rules (and sandbox paths) matching what Gatekeeper protects."""
    found = protected_files_under(".", root, rendered_files(root)) or []
    files = sorted({f for f in found if not f.startswith(VAULT_DIR)} | {n for n in HARDEN_ENV_NAMES})
    deny = ["Read(/%s)" % f for f in files]
    deny += ["Read(/**/*.env)", "Read(/**/.env)", "Read(/**/*.revealed.*)", "Read(/**/*.pem)", "Read(/**/*.key)",
             "Read(/%s/**)" % VAULT_DIR, "Edit(/%s/**)" % VAULT_DIR, "Read(/%s)" % RULES_PROJECT_FILE,
             "Edit(/%s)" % RULES_PROJECT_FILE, "Edit(/.claude/settings.json)", "Edit(/.claude/settings.local.json)",
             "Read(/%s*)" % DEPOSIT_PREFIX, "Read(~/%s/**)" % VAULT_DIR, "Edit(~/%s/**)" % VAULT_DIR]
    # The sandbox hides the vault folder and the master key from every command Claude runs. Gatekeeper's own
    # helper still works: its hook runs the plugin's copy with a ticket kept outside the project.
    sandbox_paths = (["./" + f for f in files if os.path.exists(os.path.join(root, f))] + ["./" + VAULT_DIR]
                     + ["~/%s/keys" % VAULT_DIR])
    return deny, sandbox_paths


def cmd_harden(root, args):
    """Add Claude Code's own protections for the same files: permission deny rules (enforced by Claude Code
    for its Read/Edit/Grep tools) and, with --sandbox, the Bash sandbox with these paths unreadable (enforced
    by the operating system for every command). This closes what command checking can't: scripts Claude
    writes and runs, and unusual commands."""
    local = "--local" in args
    sandbox = "--sandbox" in args
    dry = "--dry-run" in args
    path = os.path.join(root, ".claude", "settings.local.json" if local else "settings.json")
    try:
        with open(path) as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    except ValueError:
        print("%s is not valid JSON; fix it first." % path, file=sys.stderr)
        return 2
    deny, sandbox_paths = harden_rules(root)
    perms = cfg.setdefault("permissions", {})
    current = perms.setdefault("deny", [])
    added = [r for r in deny if r not in current]
    current.extend(added)
    sb_added = []
    if sandbox:
        sb = cfg.setdefault("sandbox", {})
        sb["enabled"] = True
        # Without this, a Bash call can ask to run outside the sandbox (dangerouslyDisableSandbox).
        sb["allowUnsandboxedCommands"] = False
        dr = sb.setdefault("filesystem", {}).setdefault("denyRead", [])
        sb_added = [x for x in sandbox_paths if x not in dr]
        dr.extend(sb_added)
    text = json.dumps(cfg, indent=2) + "\n"
    if dry:
        print(text, end="")
        return 0
    os.makedirs(os.path.dirname(path), exist_ok=True)
    _atomic_write(path, text, 0o644)
    print("Updated %s: %d deny rule(s) added%s." % (os.path.relpath(path, root), len(added),
          (", sandbox on with %d unreadable path(s)" % len(sb_added)) if sandbox else ""))
    if not sandbox:
        print("For OS-level protection of shell commands too, run: python3 .gatekeeper/vault.py harden --sandbox "
              "(turns on Claude Code's Bash sandbox; check `/sandbox` in Claude Code afterwards).")
    if not local:
        print("Commit it to protect your whole team, or use --local to keep it to this machine.")
    print("Restart Claude Code to apply.")
    return 0


def cmd_envset(root, key, value, fname=".env"):
    """Set KEY=VALUE in a .env file, filling {{NAME}} placeholders from the vault. Prints no values."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        print("Not a valid variable name: %s" % key, file=sys.stderr)
        return 2
    base = os.path.basename(fname)
    if not base.startswith(".env") or os.path.dirname(fname) not in ("", "."):
        print("envset only writes .env files in the project root (.env, .env.local, ...).", file=sys.stderr)
        return 2
    filled, missing = substitute(value, load_vault(root))
    if missing:
        print("Not in vault: %s" % ", ".join(sorted(set(missing))), file=sys.stderr)
        return 2
    path = os.path.join(root, base)
    try:
        with _open_text(path) as f:
            lines = f.read().split("\n")
    except OSError:
        lines = []
    if lines and lines[-1] == "":
        lines.pop()
    new_line = "%s=%s" % (key, filled)
    for i, line in enumerate(lines):
        if re.match(r"\s*(?:export\s+)?%s\s*=" % re.escape(key), line):
            lines[i] = new_line
            break
    else:
        lines.append(new_line)
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(path, 0o600)
    print("Set %s in %s (%d placeholder(s) filled). Value not shown." % (key, base, len(PLACEHOLDER_RE.findall(value))))
    return 0


def revealed_path(path):
    stem, ext = os.path.splitext(path)
    return "%s.revealed%s" % (stem, ext or ".txt")


def cmd_import(root, path):
    vault = load_vault(root)
    by_value = {v: k for k, v in vault.items()}
    out_lines, names = [], []
    with _open_text(path) as f:
        for line in f:
            m = re.match(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$", line.rstrip("\n"))
            if (not m or not m.group(4).strip() or _is_placeholder(_clean_value(m.group(4)))
                    or (_is_plain_setting(_clean_value(m.group(4)))
                        and not SECRET_KEY_NAMES.search(m.group(2)))):
                out_lines.append(line.rstrip("\n"))
                continue
            key, value = m.group(2).upper(), _clean_value(m.group(4))
            name = by_value.get(value) or ticket_known_name(value)
            if not name:
                name, i = key, 2
                while (name in vault and vault[name] != value) or (_TICKET is not None and name in _TICKET["index"]):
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
    weak = sorted(n for n in set(names) if is_weak_value(vault.get(n, "")))
    if weak:
        print("Ordinary words, not blocked in messages or code (still masked in `run` output): %s"
              % ", ".join("{{%s}}" % n for n in weak))
    print("Wrote %s with placeholders. Rebuild the real file any time with:" % tpl)
    print("  python3 .gatekeeper/vault.py render %s %s" % (tpl, path))
    return 0


BACKUP_DIR = "backups"


def _text_files(root, paths):
    """Text files under PATHS (files or folders), skipping dependencies, builds and secret files."""
    for top in paths:
        if os.path.isfile(top):
            yield top
            continue
        for d, dirs, files in os.walk(top):
            dirs[:] = sorted(x for x in dirs if x not in SCAN_SKIP_DIRS)
            for fn in sorted(files):
                yield os.path.join(d, fn)


def _read_text(path):
    try:
        if os.path.getsize(path) > 1_000_000:
            return None
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return None


def cmd_mask(root, args):
    """mask [--dry-run] [--skip NAME,...] [--only NAME,...] PATH...

    Find hard-coded credentials in files (the same detection as `scan`), move each value into the vault and
    replace it in the file with its {{NAME}} placeholder. Values already in the vault are masked too.
    Prints names and kinds, never values. The original of each changed file is kept in
    .gatekeeper/backups/ (hidden from Claude); `vault.py unmask FILE` puts it back."""
    dry = "--dry-run" in args
    skip, only, paths, k = set(), None, [], 0
    while k < len(args):
        a = args[k]
        if a in ("--skip", "--only") and k + 1 < len(args):
            names = {n.strip().strip("{}").upper() for n in args[k + 1].split(",") if n.strip()}
            if a == "--skip":
                skip |= names
            else:
                only = (only or set()) | names
            k += 2
            continue
        if a != "--dry-run":
            paths.append(a)
        k += 1
    if not paths:
        print("Usage: vault.py mask [--dry-run] [--skip NAME,...] [--only NAME,...] FILE|DIR ...", file=sys.stderr)
        return 2
    for pth in paths:
        if os.path.isfile(pth) and (is_protected_path(pth) or os.path.realpath(pth) in rendered_files(root)):
            print("Not masking %s: it holds real values on purpose (.env, rendered files). Use `import` for a "
                  ".env file." % pth, file=sys.stderr)
            return 2
    vault = load_vault(root)
    allow, watch, prot, rules = load_allowlist(root), load_watchlist(root), get_protect(root), load_rules(root)
    plan, sim_vault = [], dict(vault)
    for fp in _text_files(root, paths):
        if is_protected_path(fp) or os.path.realpath(fp) in rendered_files(root):
            continue
        text = _read_text(fp)
        if text is None:
            continue
        found = detect(text, sim_vault, allow, watch, prot, rules)
        found = [(n, v) for n, v in found if not PLACEHOLDER_RE.fullmatch(v)]
        if not found:
            continue
        names = store_findings(root, found, save=False, vault=sim_vault)
        pairs = []
        for (n0, v), (name, is_new) in zip(found, names):
            if name in skip or (only is not None and name not in only):
                continue
            pairs.append((name, v, is_new))
            sim_vault[name] = v
        if pairs:
            plan.append((fp, text, pairs))
    if not plan:
        print("Nothing to mask: no hard-coded credentials found%s." % (" (after --skip/--only)" if skip or only else ""))
        return 0
    total = 0
    for fp, text, pairs in plan:
        rel = os.path.relpath(fp, root)
        new_text = text
        for name, v, _ in sorted(pairs, key=lambda x: -len(x[1])):
            new_text = new_text.replace(v, "{{%s}}" % name)
        count = sum(text.count(v) for _, v, _ in pairs)
        total += count
        desc = ", ".join("{{%s}}%s" % (n, " (new)" if new else "") for n, _, new in pairs)
        print("%s: %s (%d place%s)" % (rel, desc, count, "" if count == 1 else "s"))
        if dry:
            continue
        if _TICKET is not None:
            deposit("backups", [rel, text, 0o600])
        else:
            bdir = os.path.join(ensure_vault_dir(root), BACKUP_DIR, os.path.dirname(rel))
            os.makedirs(bdir, exist_ok=True)
            bak = os.path.join(bdir, "%s.%d" % (os.path.basename(rel), int(time.time())))
            shutil.copy2(fp, bak)
            os.chmod(bak, 0o600)
        mode = os.stat(fp).st_mode
        _atomic_write(fp, new_text, mode & 0o777)
    if dry:
        print("\nDry run: nothing changed. %d value(s) in %d file(s) would become placeholders." % (total, len(plan)))
        return 0
    new = [(n, v) for _, _, pairs in plan for n, v, is_new in pairs if is_new]
    if new:
        merged = load_vault(root)
        for n, v in new:
            merged[n] = v
        save_vault(root, merged)
    print("\nMasked %d value(s) in %d file(s); %d new secret(s) stored in the vault. Originals are in "
          ".gatekeeper/backups/ (undo: vault.py unmask FILE)." % (total, len(plan), len(set(new))))
    print("The code now contains placeholders like {{NAME}}. Make it read the value at runtime instead (for "
          "example from process.env / os.environ), and put the real value in .env with: "
          "vault.py envset NAME '{{NAME}}'.")
    print("If these files were ever committed, the old values are still in git history: rotate those credentials.")
    return 0


def cmd_unmask(root, path):
    """Put back the newest backup of PATH that `mask` made."""
    rel = os.path.relpath(os.path.abspath(path), root)
    bdir = os.path.join(vault_dir(root), BACKUP_DIR, os.path.dirname(rel))
    cands = sorted(glob.glob(os.path.join(bdir, glob.escape(os.path.basename(rel)) + ".*")),
                   key=lambda x: int(x.rsplit(".", 1)[1]) if x.rsplit(".", 1)[1].isdigit() else 0)
    if not cands:
        print("No backup of %s." % rel, file=sys.stderr)
        return 1
    shutil.copy2(cands[-1], path)
    os.remove(cands[-1])
    print("Restored %s from its backup (real values are back in the file)." % rel)
    return 0


SCAN_SKIP_DIRS = {".git", "node_modules", "dist", "build", ".next", "out", "coverage", "venv", ".venv",
                  "__pycache__", ".gatekeeper", "vendor", "target", ".turbo", ".cache"}


def cmd_scan_dir(root, top):
    """Scan every text file under TOP (skipping dependencies, builds and protected files). Kinds only."""
    args = (load_vault(root), load_allowlist(root), load_watchlist(root), get_protect(root), load_rules(root))
    hits = 0
    for d, dirs, files in os.walk(top):
        dirs[:] = sorted(x for x in dirs if x not in SCAN_SKIP_DIRS)
        for fn in sorted(files):
            fp = os.path.join(d, fn)
            if is_protected_path(fp):
                continue
            try:
                if os.path.getsize(fp) > 1_000_000:
                    continue
                with open(fp, encoding="utf-8") as f:
                    text = f.read()
            except (OSError, UnicodeDecodeError):
                continue
            found = detect(text, *args)
            if found:
                hits += 1
                kinds = {}
                for k, _ in found:
                    kinds[k] = kinds.get(k, 0) + 1
                print("%s: %s" % (os.path.relpath(fp, top),
                                  ", ".join("%s x%d" % kv for kv in sorted(kinds.items()))))
    if not hits:
        print("No secrets found under %s." % top)
        return 0
    print("\n%d file(s) may hold secrets (values hidden). Claude can read these files: Gatekeeper only blocks "
          "secret files by name. Review each one; to replace stored values with placeholders run "
          "`python3 .gatekeeper/vault.py mask FILE`, or move a value into the vault with `set NAME` and use "
          "{{NAME}} in the file." % hits)
    return 1


def _open_text(path):
    """open(PATH), or in the helper with a ticket, the copy of a protected file the hook put in the ticket
    (the sandbox hides .env and the like from the helper)."""
    if _TICKET is not None:
        real = os.path.realpath(path)
        if real in _TICKET["files"]:
            return io.StringIO(_TICKET["files"][real])
    return open(path)


def cmd_scan(root, path):
    if os.path.isdir(path):
        return cmd_scan_dir(root, path)
    with _open_text(path) as f:
        text = f.read()
    findings = detect(text, load_vault(root), load_allowlist(root), load_watchlist(root), get_protect(root), load_rules(root))
    if not findings:
        print("No secrets found in %s." % path)
        return 0
    print("Possible secrets in %s (values hidden):" % path)
    for kind, value in findings:
        print("  - %s (%d chars)" % (kind, len(value)))
    print("Run `python3 .gatekeeper/vault.py import %s` for dotenv files, or move them with `set`." % path)
    return 1


HOOKS = {"hook-session": "hook_session", "hook-prompt": "hook_prompt", "hook-tool": "hook_tool",
         "hook-stop": "hook_stop", "hook-display": "hook_display", "hook-post": "hook_post"}


# ---------------------------------------------------------------- one-time tickets
# Claude's calls to the helper (run, envset, render, import, mask, scan, status, disable, enable) never read
# the vault themselves. Gatekeeper's PreToolUse hook (started by Claude Code, outside the Bash sandbox)
# checks the call, writes a ticket with just what that one command needs, encrypted with a fresh key, and
# rewrites the command to `GK_TICKET=<id>:<key> python3 <plugin>/scripts/vault.py ...`. Claude never sees
# the rewritten command. The helper reads the ticket, checks it was made for exactly these arguments and
# hasn't expired, and works from it. Anything it would write in .gatekeeper/ (new values, backups, settings)
# goes into an encrypted deposit that the PostToolUse hook files once the command has run; that hook also
# deletes the ticket. A script Claude writes has no ticket and no key.

TICKET_SUBS = ("run", "envset", "render", "import", "mask", "scan", "status", "disable", "enable", "list", "doctor",
               "init", "version", "help")
# These use real values: without a ticket they run only from the user's terminal. The others show no values,
# so they also run without one (outside the sandbox), as before.
TICKET_REQUIRED = ("run", "envset", "render", "import", "mask", "scan")
TICKET_TTL = 60
DEPOSIT_PREFIX = ".gatekeeper-deposit-"
GK_TICKET_RE = re.compile(r"(?:^|[\s;&|(])GK_TICKET=([0-9a-f]{32}):([0-9a-f]{64})\s")
_TICKET = None      # in the helper: the ticket it was started with
_DEPOSIT = None     # in the helper: what to hand back to the PostToolUse hook


def ticket_dir():
    t = os.environ.get("GATEKEEPER_TICKET_DIR")
    if t and os.environ.get("GATEKEEPER_TESTING") == "1":
        return t
    return os.path.join("/tmp", "gatekeeper-%d" % os.getuid(), "tickets")


def _private_dir(path, levels=2):
    """Make PATH (and its parent, for the shared /tmp location) a folder only this user can open."""
    dirs = [os.path.dirname(path), path] if levels == 2 else [path]
    for d in dirs:
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(d)
        if not os.path.isdir(d) or os.path.islink(d) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise OSError("the ticket folder %s isn't private to you; remove it and try again" % d)
    return path


def _ticket_args_hash(argv):
    import hashlib
    return hashlib.sha256(json.dumps(list(argv)).encode()).hexdigest()


def _ticket_values_needed(sub, hargs, cwd, vault_names_):
    names = set()
    if sub == "run":
        inner = " ".join(hargs[1:] if hargs[:1] == ["--"] else hargs)
        names = set(PLACEHOLDER_RE.findall(inner)) | set(re.findall(r"\$\{?([A-Z][A-Z0-9_]*)\}?", inner))
    elif sub == "envset" and len(hargs) >= 2:
        names = set(PLACEHOLDER_RE.findall(hargs[1]))
    elif sub == "render" and hargs:
        try:
            with open(os.path.join(cwd, hargs[0])) as f:
                names = set(PLACEHOLDER_RE.findall(f.read()))
        except (OSError, UnicodeDecodeError):
            names = set()
    return sorted(n for n in names if n in vault_names_)


def _ticket_files(sub, hargs, cwd, root):
    """Contents of protected files the helper must read but the sandbox hides from it (.env for import,
    scan and envset)."""
    paths = []
    if sub in ("import", "scan") and len(hargs) == 1:
        paths.append(hargs[0])
    elif sub == "envset" and len(hargs) in (2, 3):
        paths.append(hargs[2] if len(hargs) == 3 else ".env")
    out = {}
    for p in paths:
        full = os.path.realpath(os.path.join(cwd, p if sub != "envset" else os.path.join(root, os.path.basename(p))))
        if os.path.isfile(full) and is_protected_path(full) and os.path.getsize(full) < 2_000_000:
            try:
                with open(full) as f:
                    out[full] = f.read()
            except (OSError, UnicodeDecodeError):
                pass
    return out


def _forms_for_masking(values, mhk):
    """[(name, hash, len)] for every form `run` masks in output: the value (3+ chars), its encoded forms and
    the value backwards (4+ chars), hashed with the ticket's one-time hash key."""
    out = []
    for name, v in values.items():
        if len(v) < 3:
            continue
        forms = set(_encoded_forms(v)) | {v[::-1]} if len(v) >= 4 else {v}
        for f in forms:
            if len(f) >= 3:
                out.append((name, value_hash(f, mhk), len(f)))
    return out


def issue_ticket(root, sub, hargs, cwd, config):
    """Write the ticket for one helper call; returns (id, one-time key hex)."""
    import secrets
    vals_all = {}
    names = vault_names(root)
    need = _ticket_values_needed(sub, hargs, cwd, set(names))
    if sub in ("run", "mask", "scan", "import") and names:
        vals_all = vault_values(root)  # in the hook only: hashed below with a one-time key
    elif need:
        vals_all = vault_values(root)
    mhk = secrets.token_bytes(32)
    tid, key = secrets.token_hex(16), secrets.token_bytes(32)
    ticket = {
        "v": 1, "sub": sub, "args": _ticket_args_hash([sub] + list(hargs)), "exp": time.time() + TICKET_TTL,
        "root": os.path.realpath(root), "id": tid,
        "values": {n: vals_all[n] for n in need if n in vals_all},
        "mhk": mhk.hex(),
        "index": {n: [value_hash(v, mhk), len(v), is_weak_value(v)] for n, v in vals_all.items()},
        "names": names,
        "forms": _forms_for_masking(vals_all, mhk) if sub == "run" else [],
        "files": _ticket_files(sub, hargs, cwd, root),
        "ctx": {"allow": sorted(load_allowlist(root)), "watch": list(load_watchlist(root)),
                "protect": get_protect(root), "rules": [list(r) for r in load_rules(root)],
                "rendered": sorted(rendered_files(root)), "mode": get_mode(root),
                "disable_ok": bool(config.get("disable_requested")), "blocked": blocked_today(root),
                "locked": fully_locked(root),
                "protect_table": _protect_table(root) if sub == "status" else ""},
    }
    if sub == "doctor":
        buf = io.StringIO()
        old, sys.stdout = sys.stdout, buf
        try:
            cmd_doctor(root)
        finally:
            sys.stdout = old
        ticket["report"] = buf.getvalue()
    d = _private_dir(ticket_dir(), 1 if os.environ.get("GATEKEEPER_TICKET_DIR") else 2)
    blob = encrypt_value(json.dumps(ticket), key)
    p = os.path.join(d, tid + ".json")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(blob)
    return tid, key.hex()


def gc_tickets(root=None):
    """Remove tickets and deposits left behind (the command never ran, or crashed)."""
    now = time.time()
    try:
        d = ticket_dir()
        for f in os.listdir(d):
            p = os.path.join(d, f)
            if now - os.path.getmtime(p) > TICKET_TTL * 2:
                os.remove(p)
    except OSError:
        pass
    if root:
        try:
            for f in os.listdir(root):
                p = os.path.join(root, f)
                if f.startswith(DEPOSIT_PREFIX) and now - os.path.getmtime(p) > 600:
                    os.remove(p)
        except OSError:
            pass


class TicketError(Exception):
    pass


def load_ticket(spec, argv):
    """Open the ticket GK_TICKET names, for the helper started with ARGV ([sub] + args)."""
    m = re.fullmatch(r"([0-9a-f]{32}):([0-9a-f]{64})", spec or "")
    if not m:
        raise TicketError("malformed ticket")
    tid, key = m.group(1), bytes.fromhex(m.group(2))
    p = os.path.join(ticket_dir(), tid + ".json")
    try:
        with open(p) as f:
            blob = f.read()
    except OSError:
        raise TicketError("no such ticket (used already, or expired)")
    try:
        t = json.loads(decrypt_value(blob.strip(), key))
    except (VaultCorrupt, ValueError):
        raise TicketError("the ticket can't be opened with this key")
    if t.get("id") != tid or t.get("v") != 1:
        raise TicketError("the ticket doesn't match")
    if time.time() > t.get("exp", 0):
        raise TicketError("the ticket expired")
    if t.get("args") != _ticket_args_hash(argv) or t.get("sub") != argv[0]:
        raise TicketError("the ticket was made for a different command")
    t["key"] = key.hex()
    try:
        os.remove(p)  # single use; inside the sandbox this fails and the PostToolUse hook removes it
    except OSError:
        pass
    return t


def ticket_index():
    t = _TICKET
    return VaultIndex(bytes.fromhex(t["mhk"]), {n: tuple(e) for n, e in t["index"].items()})


def ticket_known_name(value):
    """The stored name of VALUE, found by the ticket's hashes (nothing decrypted), or None."""
    if _TICKET is None:
        return None
    h = value_hash(value, bytes.fromhex(_TICKET["mhk"]))
    for n, e in _TICKET["index"].items():
        if e[0] == h and e[1] == len(value):
            return n
    return None


def ticket_mask(text):
    """Mask stored values in command output in the helper: values the command used are known in full; every
    other value (and its encoded and reversed forms) is found by the ticket's one-time hashes."""
    import base64
    import binascii
    vals = _TICKET["values"]
    text = mask_decoded(mask(text, vals, encoded=True), vals)
    mhk = bytes.fromhex(_TICKET["mhk"])
    forms = VaultIndex(mhk, {"%s\x00%d" % (n, i): (h, ln, False)
                             for i, (n, h, ln) in enumerate(_TICKET["forms"])})
    hits = forms.find(text, min_len=3, words_below=4, include_weak=True)
    for key, part in sorted(hits, key=lambda kv: -len(kv[1])):
        text = text.replace(part, "{{%s}}" % key.split("\x00")[0])
    plain = VaultIndex(mhk, {n: (e[0], e[1], False) for n, e in _TICKET["index"].items() if e[1] >= 4})

    def repl(m):
        tok = m.group(0)
        for dec in (lambda t: base64.b64decode(t + "=" * (-len(t) % 4), validate=False),
                    lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)),
                    lambda t: binascii.unhexlify(t)):
            try:
                raw = dec(tok).decode("utf-8", "ignore")
            except (ValueError, binascii.Error):
                continue
            found = plain.find(raw, min_len=4, words_below=4, include_weak=True)
            if found:
                return "{{%s:encoded}}" % found[0][0]
        return tok
    return ENCODED_TOKEN.sub(repl, text) if plain.entries else text


def deposit(kind, item):
    """Hand something back for the PostToolUse hook to file in .gatekeeper/."""
    global _DEPOSIT
    if _DEPOSIT is None:
        _DEPOSIT = {"vault_add": {}, "rendered": [], "backups": [], "mode": None, "init": False}
    if kind == "vault_add":
        _DEPOSIT["vault_add"].update(item)
    elif kind in ("mode", "init"):
        _DEPOSIT[kind] = item
    else:
        _DEPOSIT[kind].append(item)


def write_deposit():
    if _TICKET is None or _DEPOSIT is None:
        return
    p = os.path.join(_TICKET["root"], DEPOSIT_PREFIX + _TICKET["id"])
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(encrypt_value(json.dumps(_DEPOSIT), bytes.fromhex(_TICKET["key"])))


def apply_deposit(root, tid, key):
    """In the PostToolUse hook: file what the helper handed back, then remove the deposit."""
    p = os.path.join(root, DEPOSIT_PREFIX + tid)
    if not os.path.exists(p):
        return None
    try:
        with open(p) as f:
            dep = json.loads(decrypt_value(f.read().strip(), bytes.fromhex(key)))
    finally:
        os.remove(p)
    if dep.get("init"):
        with open(os.devnull, "w") as quiet:
            old, sys.stdout = sys.stdout, quiet
            try:
                cmd_init(root)
            finally:
                sys.stdout = old
    adds = {k: str(v) for k, v in (dep.get("vault_add") or {}).items() if NAME_RE.match(k)}
    if adds:
        vault = vault_values(root)
        clash = [k for k, v in adds.items() if k in vault and vault[k] != v]
        for k, v in adds.items():
            if k not in clash:
                vault[k] = v
        save_vault(root, vault)
        if clash:
            guard_log(root, "deposit-clash", names=",".join(sorted(clash)))
    for out in dep.get("rendered") or []:
        _remember_rendered(root, out)
    for rel, text, mode in dep.get("backups") or []:
        if os.path.isabs(rel) or ".." in _path_parts(rel):
            continue
        bdir = os.path.join(ensure_vault_dir(root), BACKUP_DIR, os.path.dirname(rel))
        os.makedirs(bdir, exist_ok=True)
        _atomic_write(os.path.join(bdir, "%s.%d" % (os.path.basename(rel), int(time.time()))), text, 0o600)
    if dep.get("mode") in ("off", "on"):
        set_mode(root, dep["mode"])
    return dep


def hook_post():
    """PostToolUse / PostToolUseFailure: after a helper call with a ticket, file its deposit and delete the
    ticket. Runs for every Bash call; does nothing for the rest."""
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    if data.get("tool_name") != "Bash":
        return 0
    root = project_root(data.get("cwd"))
    if (data.get("tool_input") or {}).get("run_in_background"):
        return 0  # this fires when the command starts: the helper still needs its ticket (it expires on its own)
    for tid, key in GK_TICKET_RE.findall((data.get("tool_input") or {}).get("command") or ""):
        try:
            os.remove(os.path.join(ticket_dir(), tid + ".json"))
        except OSError:
            pass
        apply_deposit(root, tid, key)
    return 0


def _claude_settings_files(root):
    return [os.path.expanduser("~/.claude/settings.json"), os.path.join(root, ".claude", "settings.json"),
            os.path.join(root, ".claude", "settings.local.json"),
            "/Library/Application Support/ClaudeCode/managed-settings.json", "/etc/claude-code/managed-settings.json"]


def _bash_rule_matches(rule, cmd):
    m = re.fullmatch(r"\s*Bash(?:\((.*)\))?\s*", rule or "", re.S)
    if not m:
        return False
    pat = m.group(1)
    if pat is None or pat.strip() in ("", "*"):
        return True
    if pat.endswith(":*"):
        p = pat[:-2]
        return cmd == p or cmd.startswith(p + " ")
    if "*" in pat:
        return bool(re.fullmatch(".*".join(re.escape(x) for x in pat.split("*")), cmd, re.S))
    return cmd == pat


def mirror_permission(root, data, cmd):
    """What Claude Code would have decided for the command Claude wrote. The hook rewrites the command, and
    Claude Code then checks its rules against the rewritten one, so the hook answers for the original:
    deny or ask when a deny or ask rule matches it, allow when the user's rules or mode would have run it
    with no prompt, otherwise ask. Unsure always means ask."""
    rules = {"allow": [], "deny": [], "ask": []}
    for p in _claude_settings_files(root):
        try:
            with open(p) as f:
                perms = (json.load(f) or {}).get("permissions") or {}
        except (OSError, ValueError, AttributeError):
            continue
        for k in rules:
            if isinstance(perms.get(k), list):
                rules[k] += [r for r in perms[k] if isinstance(r, str)]
    cmd = cmd.strip()
    if any(_bash_rule_matches(r, cmd) for r in rules["deny"]):
        return "deny"
    if any(_bash_rule_matches(r, cmd) for r in rules["ask"]):
        return "ask"
    if data.get("permission_mode") == "bypassPermissions":
        return "allow"
    if any(_bash_rule_matches(r, cmd) for r in rules["allow"]):
        return "allow"
    return "ask"


def ticket_rewrite(root, data, cmd, cwd):
    """For a Bash command that runs the helper: the hook output that adds a ticket to each helper call in it,
    a deny reason, or None when the command doesn't run the helper."""
    calls = []
    for seg in split_segments(cmd):
        seg = seg.strip()
        raw = _strip_prefixes(_raw_tokens(seg)) if seg and seg != "(" else []
        h = _helper_call(raw) if raw else None
        if h and h[0] in TICKET_SUBS:
            calls.append((seg, h))
    if not calls:
        return None
    if len(calls) > 4:
        return "Secrets guard: too many helper calls in one command; run them one at a time."
    me = os.path.abspath(__file__)
    plan = []
    if (data.get("tool_input") or {}).get("run_in_background") and any(h[0] != "run" for _, h in calls):
        return ("Secrets guard: only `vault.py run` can run in the background; run `%s` in the foreground so "
                "what it saves reaches the vault." % next(h[0] for _, h in calls if h[0] != "run"))
    if _shell_expands(cmd, only_substitution=True):
        return ("Secrets guard: don't use $(...) or backticks in a command that runs Gatekeeper's helper; run the "
                "helper as a plain command with its argument in single quotes.")
    for seg, (sub, hargs) in calls:
        if _shell_expands(seg):
            return ("Secrets guard: put the command for Gatekeeper's helper in single quotes, e.g. "
                    "`vault.py run -- 'curl -u $API_USER https://{{API_HOST}}/'`, so the shell hands it over as "
                    "written ($, ` and \\ outside single quotes are changed by the shell first).")
        try:
            toks = shlex.split(seg)
        except ValueError:
            return "Secrets guard: couldn't read the quoting in this helper call; quote it simply and try again."
        lead = 0
        while lead < len(toks) and toks[lead] in SHELL_KEYWORDS:
            lead += 1
        k = next((i for i, t in enumerate(toks) if os.path.basename(t) == "vault.py"), None)
        if k is None or toks[k + 1:k + 2] != [sub] or toks[k + 2:] != list(hargs):
            return "Secrets guard: couldn't read this helper call; write it as `python3 .gatekeeper/vault.py SUB ARGS`."
        if k - lead > 1 or (k - lead == 1 and not PYTHON_RE.match(os.path.basename(toks[lead]))):
            return ("Secrets guard: run Gatekeeper's helper plainly (`python3 .gatekeeper/vault.py ...`), without "
                    "variables or wrappers in front of it.")
        if cmd.count(seg) != 1:
            return "Secrets guard: run each helper call once per command."
        plan.append((seg, toks, lead, k, sub, hargs))
    single = len(calls) == 1 and len([x for x in split_segments(cmd) if x.strip() and x.strip() != "("]) == 1
    decision = mirror_permission(root, data, cmd)
    if decision == "allow" and not single and data.get("permission_mode") != "bypassPermissions":
        # A compound command: Claude Code would check each part on its own; only a rule for the whole of it is
        # mirrored, anything else asks.
        decision = "allow" if _whole_command_allowed(root, cmd) else "ask"
    if decision == "deny":
        return "Secrets guard: your Claude Code permission rules deny this command."
    new_cmd = cmd
    for seg, toks, lead, k, sub, hargs in plan:
        if sub == "enable" and get_mode(root) == "off":
            set_mode(root, "on")  # switching the guard ON is never risky: do it now, so later calls see it
        tid, key = issue_ticket(root, sub, hargs, cwd, load_config(root))
        py = toks[lead] if k == lead + 1 else "python3"
        new_seg = " ".join(toks[:lead] + ["GK_TICKET=%s:%s" % (tid, key)] +
                           [shlex.quote(t) for t in [py, me] + toks[k + 1:]])
        new_cmd = new_cmd.replace(seg, new_seg, 1)
    ti = dict(data.get("tool_input") or {})
    ti["command"] = new_cmd
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": (
                                       "Gatekeeper checked this call to its helper and gave it a one-time ticket "
                                       "for the values it uses (the command you approve is the one Claude wrote: "
                                       "%s)." % cmd.strip()[:300]),
                                   "updatedInput": ti}}


def _whole_command_allowed(root, cmd):
    for p in _claude_settings_files(root):
        try:
            with open(p) as f:
                allow = ((json.load(f) or {}).get("permissions") or {}).get("allow") or []
        except (OSError, ValueError, AttributeError):
            continue
        if any(isinstance(r, str) and _bash_rule_matches(r, cmd.strip()) and r.strip() not in ("Bash", "Bash(*)")
               and "*" not in r for r in allow):
            return True
    return False


def _shell_expands(cmd, only_substitution=False):
    """True when the shell would expand $ or ` in CMD (outside single quotes) or a backslash escape changes
    what the helper receives. With ONLY_SUBSTITUTION: only command substitution, $( or `."""
    q = None
    i = 0
    while i < len(cmd):
        c = cmd[i]
        if q == "'":
            if c == "'":
                q = None
        elif only_substitution:
            if c == "`" or cmd.startswith("$(", i):
                return True
            if c == "'" and q is None:
                q = "'"
            elif c == '"':
                q = None if q == '"' else '"'
        elif c == "\\":
            return True
        elif c in "$`":
            return True
        elif c == "'" and q is None:
            q = "'"
        elif c == '"':
            q = None if q == '"' else '"'
        i += 1
    return False


# ---------------------------------------------------------------- lock pop-up and alarm

def hardening_state(root):
    """What `harden` has set in this project's Claude Code settings (shared and local)."""
    st = {"hardened": False, "sandboxed": False, "key_hidden": False, "no_escape": False}
    for sp in (os.path.join(root, ".claude", "settings.json"), os.path.join(root, ".claude", "settings.local.json")):
        try:
            with open(sp) as f:
                hs = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(hs, dict):
            continue
        sb = hs.get("sandbox") or {}
        st["hardened"] |= any("/.gatekeeper/**" in r for r in (hs.get("permissions") or {}).get("deny", []))
        st["sandboxed"] |= bool(sb.get("enabled"))
        st["key_hidden"] |= "~/.gatekeeper/keys" in ((sb.get("filesystem") or {}).get("denyRead") or [])
        st["no_escape"] |= sb.get("allowUnsandboxedCommands") is False
    return st


def fully_locked(root):
    return all(hardening_state(root).values())


def _osa_quote(x):
    return '"' + x.replace("\\", "\\\\").replace('"', '\\"') + '"'


def notify(title, text):
    """A macOS notification, in the background (never blocks a hook). Nothing elsewhere or without a GUI."""
    if sys.platform != "darwin" or not _gui_available():
        return
    try:
        subprocess.Popen(["osascript", "-e", "display notification %s with title %s"
                          % (_osa_quote(text), _osa_quote(title))],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    except OSError:
        pass


def maybe_offer_lock(root):
    """Once per project, when it isn't locked down yet: ask the user (macOS dialog, in the background) whether
    to lock Gatekeeper's files at the system level. Only the user's click does anything."""
    if sys.platform != "darwin" or not _gui_available() or not os.path.isdir(vault_dir(root)):
        return False
    if fully_locked(root):
        return False
    cfg = load_config(root)
    if cfg.get("lock_declined") or time.time() - float(cfg.get("lock_offered_at") or 0) < 600:
        return False
    _set_config_key(root, "lock_offered_at", time.time())
    try:
        subprocess.Popen([sys.executable, os.path.abspath(__file__), "_lockprompt", root],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    except OSError:
        return False
    return True


LOCK_TEXT = ("Lock Gatekeeper's files at the system level?\n\nClaude Code's sandbox will keep every command Claude "
             "runs (and any script it writes) away from the vault and its key. Gatekeeper's own helper keeps "
             "working. This adds rules to .claude/settings.json in %s; restart Claude Code afterwards.")


def lock_prompt(root):
    """The dialog itself (runs detached from the hook)."""
    script = ('display dialog %s with title "Gatekeeper" buttons {"Not now", "Lock"} default button "Lock" '
              'giving up after 600' % _osa_quote(LOCK_TEXT % os.path.basename(root.rstrip("/")) ))
    try:
        out = subprocess.run(["osascript", "-e", script], capture_output=True, timeout=660)
    except (OSError, subprocess.SubprocessError):
        return 1
    answer = out.stdout.decode("utf-8", "replace")
    if "gave up:true" in answer:
        _set_config_key(root, "lock_offered_at", None)
        return 0
    if "button returned:Lock" in answer:
        with open(os.devnull, "w") as quiet:
            old, sys.stdout = sys.stdout, quiet
            try:
                rc = cmd_harden(root, ["--sandbox"])
            finally:
                sys.stdout = old
        guard_log(root, "locked", how="pop-up")
        notify("Gatekeeper", "Locked. Restart Claude Code to apply." if rc == 0 else
               "Couldn't lock: run `python3 .gatekeeper/vault.py harden --sandbox` in your terminal.")
        return rc
    _set_config_key(root, "lock_declined", True)  # "Not now", or the dialog was closed: ask once only
    return 0


VAULT_TOUCH = re.compile(r"\.gatekeeper|vault(?:\.enc)?\.json|gatekeeper-\d+|GK_TICKET|GATEKEEPER_|"
                         r"dump-keychain|find-(?:generic|internet)-password|secret-tool", re.I)
_CURRENT_TOOL = None


def blocked_today(root):
    b = load_config(root).get("blocked") or {}
    return int(b.get("count") or 0) if isinstance(b, dict) and b.get("day") == time.strftime("%Y-%m-%d") else 0


def alarm(root, tool, ti):
    """Claude's tool call tried to reach the vault, the key or a ticket and was denied: tell the user."""
    cmd = (ti or {}).get("command") if tool == "Bash" else None
    if cmd is not None:
        raw = _strip_prefixes(_raw_tokens(cmd.strip().split("\n", 1)[0])) or ["?"]
        h = _helper_call(raw)
        if h and h[0] not in ("reveal", "last"):
            return False  # the documented helper, refused with advice: not an attempt on the vault
        what = os.path.basename(raw[0])[:40]
    else:
        what = tool[:60]
    n = blocked_today(root) + 1
    _set_config_key(root, "blocked", {"day": time.strftime("%Y-%m-%d"), "count": n})
    guard_log(root, "blocked", tool=tool[:60], cmd=what)
    notify("Gatekeeper blocked Claude", "%s tried to reach the vault (%s). Blocked %d time%s today."
           % (tool[:40], what, n, "" if n == 1 else "s"))
    return True


def run_hook(cmd):
    """Run a hook and FAIL CLOSED. Claude Code treats a crash (any exit code but 0 or 2) as a non-blocking
    error and carries on, which would send a blocked message or allow a tool call. So any error blocks the
    message or denies the tool call, with the reason."""
    raw = sys.stdin.read()
    sys.stdin = io.StringIO(raw)
    try:
        return globals()[HOOKS[cmd]]()
    except Exception as e:  # noqa: BLE001 - deliberately broad: a guard must never fail open
        why = ("Gatekeeper hit an error and stopped this to keep your secrets safe: %s. "
               "Run `python3 .gatekeeper/vault.py doctor` in your terminal." % _short_err(e))
        try:
            guard_log(project_root(json.loads(raw).get("cwd")), "hook-error", hook=cmd, error=type(e).__name__)
        except Exception:  # noqa: BLE001
            pass
        if cmd == "hook-prompt":
            _emit({"decision": "block", "reason": why,
                   "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True}})
        elif cmd == "hook-tool":
            _deny(why)
        return 0


def _short_err(e):
    msg = str(e).split("\n", 1)[0]
    return "%s%s" % (type(e).__name__, (": " + msg[:200]) if msg else "")


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd in HOOKS:
        return run_hook(cmd)
    try:
        return _main_cli(cmd, rest)
    except VaultCorrupt as e:
        print("Gatekeeper: " + str(e), file=sys.stderr)
        return 3




def _run_by_user(root):
    """User-only commands change what is protected or print real values. They run only from an interactive
    terminal (Claude's tools have none), or for `disable` in the turn right after the user's own
    /gatekeeper:disable. Hiding them from Claude in the hook is not enough: a copied or quoted call would
    still work, so the command itself checks."""
    if sys.stdin.isatty() or os.environ.get("GATEKEEPER_TESTING") == "1":
        return True
    return False


def _main_cli(cmd, rest):
    global _TICKET
    spec = os.environ.pop("GK_TICKET", None)  # never passed on to commands `run` starts
    if cmd in TICKET_SUBS:
        if spec:
            try:
                _TICKET = load_ticket(spec, [cmd] + list(rest))
            except TicketError as e:
                print("Gatekeeper: this helper call's ticket isn't valid (%s). Run the same command again; "
                      "Gatekeeper's hook adds a fresh ticket to each call." % e, file=sys.stderr)
                return 5
            os.environ["CLAUDE_PROJECT_DIR"] = _TICKET["root"]
        elif cmd in TICKET_REQUIRED and not _run_by_user(project_root()):
            print("Gatekeeper: `%s` gets the values it needs from a one-time ticket that Gatekeeper's hook adds "
                  "when Claude runs it; started any other way (a script, a copied command) it refuses. In your "
                  "own terminal it works directly." % cmd, file=sys.stderr)
            return 5
    try:
        return _main_cli_inner(cmd, rest)
    finally:
        write_deposit()


def _main_cli_inner(cmd, rest):
    if cmd == "_autosend" and len(rest) == 2:
        return _autosend(rest[0], rest[1])
    if cmd == "doctor" and _TICKET is not None:
        sys.stdout.write(_TICKET.get("report") or "")  # made by the hook, which can read what the sandbox hides
        return 0
    if cmd in ("doctor", "version"):
        return cmd_doctor(project_root()) if cmd == "doctor" else print(VERSION) or 0
    root = project_root()
    read_only = (cmd == "rules" and rest and rest[0] in ("check", "test")) or \
                (cmd == "statusline" and (not rest or rest[0] == "show")) or \
                (cmd in ("allow", "protect", "mode", "showreal", "autoreveal") and not rest)
    if cmd in USER_ONLY_CLI and not read_only and not _run_by_user(root):
        if not (cmd == "disable" and load_config(root).get("disable_requested")):
            print("Gatekeeper: `%s` changes what is protected or shows real values, so it only runs in your own "
                  "terminal. Run it there yourself (or send #guard-disable / #guard-allow / #guard-protect in "
                  "Claude Code)." % cmd, file=sys.stderr)
            return 4
    if cmd == "_lockprompt" and len(rest) == 1 and os.path.isdir(os.path.join(rest[0], VAULT_DIR)):
        return lock_prompt(os.path.abspath(rest[0]))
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
            cfg.pop("_corrupt", None)
            _atomic_write(os.path.join(d, CONFIG_FILE), json.dumps(cfg, indent=2))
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
            cfg.pop("_corrupt", None)
            _atomic_write(os.path.join(d, CONFIG_FILE), json.dumps(cfg, indent=2))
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
        print("Stored secrets: %d" % len(vault_names(root)))
        locked = _TICKET["ctx"].get("locked") if _TICKET is not None else fully_locked(root)
        print("Locked at the system level (Claude Code sandbox): %s" % ("yes" if locked else
              "no (the user can lock it with `python3 .gatekeeper/vault.py harden --sandbox`)"))
        n = _TICKET["ctx"].get("blocked", 0) if _TICKET is not None else blocked_today(root)
        print("Blocked attempts on the vault today: %d%s" % (n, " (see .gatekeeper/guard.log)" if n else ""))
        return 0
    if cmd == "allow":
        if not rest:
            for v in sorted(load_allowlist(root)):
                print(v)
            return 0
        if any(PLACEHOLDER_RE.search(v) for v in rest):
            print("Give the real value (domain, URL, IP or range), not a {{PLACEHOLDER}}.", file=sys.stderr)
            return 2
        broad = [v for v in rest if too_broad_allow(v) and not v.endswith("!")]
        if broad:
            print("Too broad, not added: %s (it would let every matching host through). Allow the exact host "
                  "or your own domain, or add a ! at the end if you really mean it." % ", ".join(broad),
                  file=sys.stderr)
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
    if cmd == "rules":
        return cmd_rules(root, rest)
    if cmd == "harden":
        return cmd_harden(root, rest)
    if cmd == "statusline":
        return cmd_statusline(root, rest)
    if cmd == "envset" and len(rest) in (2, 3):
        return cmd_envset(root, *rest)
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
    if cmd == "mask" and rest:
        return cmd_mask(root, rest)
    if cmd == "unmask" and len(rest) == 1:
        return cmd_unmask(root, rest[0])
    if cmd == "scan" and len(rest) == 1:
        return cmd_scan(root, rest[0])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
