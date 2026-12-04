"""Extended audit of the Gatekeeper plugin (secrets guard).

Run from the repository root:
    python3 -m unittest -v tests/test_audit.py
(GK_VAULT=/path/to/vault.py tests another copy, for example the installed plugin.)

Every value below is a dummy. Each test works in its own temp project, a temp HOME,
and a fake pbcopy, so the real vault, real clipboard and real ~/.gatekeeper are never touched.

A test whose docstring starts with [BUG] asserts the CORRECT behaviour. If it fails, the
plugin has the bug described in findings.md. Tests without [BUG] are regression checks
that should pass.
"""
import contextlib
import glob
import http.server
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gkvault import read_vault  # noqa: E402
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VAULT = os.environ.get("GK_VAULT") or os.path.join(REPO, "scripts", "vault.py")
with open(os.path.join(REPO, ".claude-plugin", "plugin.json")) as _f:
    PLUGIN_VERSION = json.load(_f)["version"]

_spec = importlib.util.spec_from_file_location("gk_vault", VAULT)
gk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gk)
# In-process calls that save the vault must never make a key in the real ~/.gatekeeper.
_KEYS = tempfile.mkdtemp(prefix="gk-keys-")
gk.key_file = lambda: os.path.join(_KEYS, "master.key")

# A fake pbcopy so copy_to_clipboard() writes to a file instead of the real clipboard.
FAKE_BIN = tempfile.mkdtemp(prefix="gk-bin-")
with open(os.path.join(FAKE_BIN, "pbcopy"), "w") as _f:
    _f.write('#!/bin/sh\ncat > "$GK_CLIP_FILE"\n')
os.chmod(os.path.join(FAKE_BIN, "pbcopy"), 0o755)
for _n in ("wl-copy", "xclip", "xsel", "clip"):
    shutil.copy(os.path.join(FAKE_BIN, "pbcopy"), os.path.join(FAKE_BIN, _n))


def found(text, vault=None, allow=(), watch=(), protect=None, rules=()):
    return gk.detect(text, vault or {}, frozenset(allow), list(watch), protect, list(rules))


def names(text, **kw):
    return {n for n, _ in found(text, **kw)}


def values(text, **kw):
    return {v for _, v in found(text, **kw)}


# ======================================================================
class DetectionTests(unittest.TestCase):
    def test_public_ipv4_flagged(self):
        self.assertIn("SERVER_IP", names("server ip 78.23.42.3 is down"))

    def test_private_ipv4_flagged(self):
        for ip in ("10.0.4.5", "172.20.1.1", "192.168.1.1"):
            self.assertIn("PRIVATE_IP", names("host %s" % ip), ip)

    def test_172_32_is_public(self):
        self.assertIn("SERVER_IP", names("host 172.32.1.1"))

    def test_loopback_and_zero_not_flagged(self):
        self.assertEqual(found("bind 127.0.0.1 and 0.0.0.0"), [])

    def test_version_number_not_flagged(self):
        self.assertEqual(found("needs version 1.2.3.4 of the lib"), [])

    def test_bug_version_with_colon_not_flagged(self):
        """Fixed in 2.2.0: 'versions: 1.2.3.4' is a version number but is flagged: the version check needs the word directly before the IP."""
        self.assertEqual(found("versions: 1.2.3.4 and node 20.19"), [])

    def test_ipv4_with_port_value_is_ip_only(self):
        self.assertIn("78.23.42.3", values("connect 78.23.42.3:5432"))

    def test_bug_octet_over_255_not_an_ip(self):
        """Fixed in 2.2.0: 999.999.999.999 is not an IP address and should not be flagged (low)."""
        self.assertEqual(found("version string 999.999.999.999"), [])

    def test_bug_defanged_ip_flagged(self):
        """Fixed in 2.2.0: Defanged IPs (78[.]23[.]42[.]3) are common in docs and chat; they should be flagged."""
        self.assertIn("SERVER_IP", names("server 78[.]23[.]42[.]3 is down"))

    def test_ipv6_global_flagged(self):
        self.assertIn("SERVER_IP", names("vm ip: 2401:4900:1c2a::5"))

    def test_ipv6_loopback_and_link_local_not_flagged(self):
        self.assertEqual(found("::1 and fe80::1"), [])

    def test_rds_endpoint_flagged(self):
        self.assertIn("RDS_ENDPOINT", names("db mydb.abc123xyz.eu-west-1.rds.amazonaws.com"))

    def test_rds_uppercase_flagged(self):
        self.assertTrue(found("MYDB.ABC123XYZ.EU-WEST-1.RDS.AMAZONAWS.COM"))

    def test_mongo_atlas_flagged(self):
        self.assertIn("DB_HOST", names("cluster0.ab1cd.mongodb.net"))

    def test_alb_region_label_flagged(self):
        self.assertIn("SERVER_HOST", names("acme-alb-1.ap-south-1.elb.amazonaws.com"))

    def test_public_sites_not_flagged(self):
        self.assertEqual(found("github.com docs.python.org www.google.com api.stripe.com claude.ai"), [])

    def test_docs_aws_not_flagged(self):
        self.assertEqual(found("see docs.aws.amazon.com"), [])

    def test_code_identifiers_not_flagged(self):
        self.assertEqual(found("req.body.name and this.state.user and console.log"), [])

    def test_file_names_not_flagged(self):
        self.assertEqual(found("open index.ts and package.json and README.md"), [])

    def test_company_domain_flagged(self):
        self.assertIn("DOMAIN", names("call api.acmecorp.io now"))

    def test_bug_company_domain_uncommon_tld_flagged(self):
        """Fixed in 2.2.0: A company domain with a ccTLD missing from COMMON_TLDS (.ng) is not guarded by default."""
        self.assertIn("DOMAIN", names("call api.mycompany.ng now"))

    def test_bug_company_email_flagged(self):
        """Fixed in 2.2.0: jane@acmecorp.in reveals the company domain; the '@' lookbehind skips it entirely."""
        self.assertTrue(found("reach jane@acmecorp.in about the release"))

    def test_gmail_not_flagged(self):
        self.assertEqual(found("mail admin@gmail.com"), [])

    def test_db_uri_with_password_flagged(self):
        self.assertIn("DATABASE_URL", names("postgresql://dbuser:dbpass123@dummy-db.neon.tech/app"))

    def test_mysql_uri_with_ip_flagged(self):
        self.assertTrue(found("mysql://root:s3cretpw@10.0.0.5:3306/app"))

    def test_aws_access_key_flagged(self):
        self.assertIn("AWS_ACCESS_KEY", names("key AKIAIOSFODNN7EXAMPLE"))

    def test_github_token_flagged(self):
        self.assertIn("GITHUB_TOKEN", names("token ghp_" + "a" * 36))

    def test_anthropic_key_flagged(self):
        self.assertIn("ANTHROPIC_API_KEY", names("key sk-ant-api03-" + "A" * 40))

    def test_stripe_key_flagged(self):
        self.assertIn("STRIPE_KEY", names("sk_live_" + "x" * 24))

    def test_jwt_flagged(self):
        self.assertIn("JWT", names("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"))

    def test_private_key_block_flagged(self):
        self.assertIn("PRIVATE_KEY", names("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"))

    def test_env_style_secret_flagged(self):
        self.assertIn("DB_PASSWORD", names("DB_PASSWORD=hunter22x please fix login"))

    def test_yaml_style_secret_flagged(self):
        self.assertTrue(found("password: hunter22x"))

    def test_bug_hyphenated_key_flagged(self):
        """Fixed in 2.2.0: X-Api-Key: <secret> is missed: KV_LINE only accepts identifiers without hyphens."""
        self.assertTrue(found("X-Api-Key: 8f3k2j9d0s8f7g6h5j"))

    def test_bug_bearer_token_header_flagged(self):
        """Fixed in 2.2.0: Authorization: Bearer <token> with an unknown token shape is missed."""
        self.assertTrue(found("Authorization: Bearer 8f3k2j9d0s8f7g6h5j"))

    def test_bug_natural_language_password_flagged(self):
        """Fixed in 2.2.0: 'my password is hunter22x' is a credential in plain words and is missed."""
        self.assertTrue(found("my password is hunter22x"))

    def test_placeholder_alone_not_flagged(self):
        self.assertEqual(found("DB_PASSWORD={{DB_PASSWORD}}"), [])

    def test_bug_placeholder_followed_by_words_not_flagged(self):
        """Fixed in 2.2.0: 'KEY={{PLACEHOLDER}} and more text' treats the whole rest of the line as the secret, so
        the message is blocked and the garbage value is stored in the vault."""
        self.assertEqual(found("DB_PASSWORD={{DB_PASSWORD}} and PASSWORD=${DB_PASSWORD}"), [])

    def test_harmless_settings_not_flagged(self):
        self.assertEqual(found("DEBUG=true PORT=3000 NODE_ENV=production LOG_LEVEL=info"), [])

    def test_changeme_password_not_flagged(self):
        self.assertEqual(found("PASSWORD=changeme"), [])

    def test_short_numeric_password_flagged_in_prompt(self):
        self.assertTrue(found("DB_PASSWORD=12345"))

    def test_vault_value_flagged_with_its_name(self):
        self.assertIn(("SERVER_IP", "78.23.42.3"), found("x 78.23.42.3 y", vault={"SERVER_IP": "78.23.42.3"}))

    def test_bug_short_vault_value_flagged(self):
        """Fixed in 2.2.0: Vault values shorter than 4 characters are never detected (low)."""
        self.assertTrue(found("pin 482 here", vault={"PIN": "482"}))

    def test_watchlist_domain_flagged(self):
        self.assertTrue(found("db.mycompany.internal", watch=["mycompany.internal"]))

    def test_protect_ips_off_keeps_private(self):
        f = names("78.23.42.3 and 10.0.0.1", protect={"ips": False})
        self.assertEqual(f, {"PRIVATE_IP"})

    def test_protect_domains_off(self):
        self.assertEqual(found("api.acmecorp.io", protect={"domains": False}), [])

    def test_protect_secrets_off(self):
        self.assertEqual(found("DB_PASSWORD=hunter22x", protect={"secrets": False}), [])

    def test_public_domains_on_guards_public_sites(self):
        self.assertTrue(found("https://github.com/x", protect={"public_domains": True}))


# ======================================================================
class AllowListTests(unittest.TestCase):
    def test_exact_value_allowed(self):
        self.assertEqual(found("78.23.42.3", allow=["78.23.42.3"]), [])

    def test_cidr_allowed_inside_range(self):
        self.assertEqual(found("10.5.5.5", allow=["10.0.0.0/8"]), [])

    def test_cidr_not_allowed_outside_range(self):
        self.assertIn("SERVER_IP", names("11.0.0.1", allow=["10.0.0.0/8"]))

    def test_domain_covers_subdomain(self):
        self.assertEqual(found("api.acmecorp.in", allow=["acmecorp.in"]), [])

    def test_domain_does_not_match_suffix_trick(self):
        self.assertTrue(found("api.notacmecorp.in", allow=["acmecorp.in"]))

    def test_wildcard_entry(self):
        self.assertEqual(found("x.staging.yourapp.in", allow=["*.staging.yourapp.in"]), [])

    def test_url_entry_allows_its_host(self):
        self.assertTrue(gk.is_allowed("api.public-service.com", {"https://api.public-service.com/v1"}))

    def test_bug_single_label_entry_does_not_allow_everything(self):
        """Fixed in 2.2.0: '#guard-allow com' exempts every .com host, including RDS endpoints. Broad entries
        should be refused or at least warned about."""
        self.assertTrue(found("db.x.rds.amazonaws.com", allow=["com"]))

    def test_host_of_variants(self):
        self.assertEqual(gk._host_of("https://user@api.x.com:8443/v1?q"), "api.x.com")
        self.assertEqual(gk._host_of("78.23.42.3:5432"), "78.23.42.3")
        self.assertEqual(gk._host_of("root@server.example.in"), "server.example.in")

    def test_add_then_remove_allow_roundtrip(self):
        root = tempfile.mkdtemp(prefix="gk-allow-")
        gk.add_allow(root, ["203.0.113.9"])
        self.assertIn("203.0.113.9", gk.load_allowlist(root))
        gk.remove_allow(root, ["203.0.113.9"])
        self.assertNotIn("203.0.113.9", gk.load_allowlist(root))


# ======================================================================
class RulesTests(unittest.TestCase):
    def rules(self, *pairs):
        return list(pairs)

    def test_domain_rule_matches_subdomain_and_apex(self):
        r = self.rules(("domain", "acmecorp.in"))
        self.assertEqual({n for n, _ in gk.rule_findings("api.acmecorp.in and acmecorp.in", r)}, {"INTERNAL_DOMAIN"})

    def test_rds_rule(self):
        r = self.rules(("rds", "*.rds.amazonaws.com"))
        self.assertIn("RDS_ENDPOINT", names("x.rds.amazonaws.com", rules=r))

    def test_ip_cidr_rule(self):
        r = self.rules(("ip", "203.0.113.0/24"))
        self.assertEqual({v for _, v in gk.rule_findings("203.0.113.77 and 203.0.114.1", r)}, {"203.0.113.77"})

    def test_private_cidr_rule_names_private(self):
        r = self.rules(("ip", "10.20.0.0/16"))
        self.assertIn(("PRIVATE_IP", "10.20.5.5"), found("10.20.5.5", rules=r))

    def test_aws_account_any_in_arn(self):
        r = self.rules(("aws_account", "any"))
        self.assertIn("999988887777", values("arn:aws:iam::999988887777:role/dev", rules=r))

    def test_aws_account_specific(self):
        r = self.rules(("aws_account", "123456789012"))
        self.assertIn("123456789012", values("account 123456789012", rules=r))

    def test_text_rule_case_insensitive(self):
        r = self.rules(("text", "Project-Falcon"))
        self.assertIn("SECRET_TEXT", names("project-falcon status", rules=r))

    def test_text_rule_no_partial_word(self):
        r = self.rules(("text", "Project-Falcon"))
        self.assertEqual(found("Project-Falcons status", rules=r), [])

    def test_name_glob_rule(self):
        r = self.rules(("name", "acme-prod-*"))
        self.assertIn("INTERNAL_NAME", names("bucket acme-prod-bucket", rules=r))

    def test_regex_rule_captures_group(self):
        r = self.rules(("regex", r"\bFAL-(\d{6})\b"))
        self.assertIn("123456", values("ticket FAL-123456", rules=r))

    def test_alb_and_redis_rules(self):
        self.assertIn("ALB_HOST", names("acme-alb-1.ap-south-1.elb.amazonaws.com", rules=self.rules(("alb", "*.elb.amazonaws.com"))))
        self.assertIn("REDIS_HOST", names("acme-c.x1.0001.aps1.cache.amazonaws.com", rules=self.rules(("redis", "*.cache.amazonaws.com"))))

    def test_host_rule(self):
        self.assertIn("SERVER_HOST", names("app-web-1.internal", rules=self.rules(("host", "app-*.internal"))))

    def test_bug_domain_rule_misses_company_email(self):
        """Fixed in 2.2.0: Org domain rule does not catch jane@acmecorp.in because of the '@' lookbehind."""
        self.assertTrue(found("reach jane@acmecorp.in", rules=self.rules(("domain", "acmecorp.in"))))

    def test_parse_rules_reports_problems_and_keeps_good(self):
        root = tempfile.mkdtemp(prefix="gk-rules-")
        with open(os.path.join(root, "gatekeeper.rules"), "w") as f:
            f.write("domain: acmecorp.in\nbogus: x\nip: 999.1.1.1\naws_account: 12\nrds: *.rds.amazonaws.com  # db\n")
        home = tempfile.mkdtemp(prefix="gk-home-")
        with mock.patch.object(os.path, "expanduser", lambda p: p.replace("~", home, 1)):
            rules, problems = gk.parse_rules(root)
        self.assertEqual(rules, [("domain", "acmecorp.in"), ("rds", "*.rds.amazonaws.com")])
        self.assertEqual(len(problems), 3)

    def test_env_rules_file_is_read(self):
        root = tempfile.mkdtemp(prefix="gk-rules-env-")
        extra = os.path.join(tempfile.mkdtemp(prefix="gk-extra-"), "extra.rules")
        with open(extra, "w") as f:
            f.write("text: Blue-Heron\n")
        home = tempfile.mkdtemp(prefix="gk-home-")
        with mock.patch.dict(os.environ, {"GATEKEEPER_RULES": extra}), \
                mock.patch.object(os.path, "expanduser", lambda p: p.replace("~", home, 1)):
            rules, _ = gk.parse_rules(root)
        self.assertIn(("text", "Blue-Heron"), rules)


# ======================================================================
class ProtectedPathTests(unittest.TestCase):
    def test_dotenv_files_protected(self):
        for p in (".env", ".env.local", "config/.env.production", "/abs/proj/.env"):
            self.assertTrue(gk.is_protected_path(p), p)

    def test_example_templates_not_protected(self):
        for p in (".env.example", ".env.template", ".env.sample"):
            self.assertFalse(gk.is_protected_path(p), p)

    def test_vault_and_revealed_protected(self):
        for p in (".gatekeeper/vault.json", "/x/y/.gatekeeper/vault.json", ".gatekeeper/last-reply.revealed.md", "app.revealed"):
            self.assertTrue(gk.is_protected_path(p), p)

    def test_keys_protected(self):
        for p in ("id_rsa", "cert.pem", "key.p12"):
            self.assertTrue(gk.is_protected_path(p), p)

    def test_rules_file_at_root_protected(self):
        self.assertTrue(gk.is_protected_path("gatekeeper.rules"))

    def test_bug_rules_file_relative_path_protected(self):
        """Fixed in 2.2.0: Claude can't read the rules file (CHANGELOG 2.1.0), but the RELATIVE path
        '.gatekeeper/guard-rules.txt' is not protected; only the absolute path is denied."""
        self.assertTrue(gk.is_protected_path(".gatekeeper/guard-rules.txt"))

    def test_normal_files_not_protected(self):
        for p in ("index.ts", "README.md", "src/config.ts"):
            self.assertFalse(gk.is_protected_path(p), p)

    def test_bug_uppercase_env_protected_on_macos(self):
        """Fixed in 2.2.0: macOS is case-insensitive: '.ENV' is the same file as '.env' but is not protected."""
        self.assertTrue(gk.is_protected_path(".ENV"))

    def test_bug_named_env_files_protected(self):
        """Fixed in 2.2.0: prod.env / secrets.env hold secrets but only the exact '.env' name is protected."""
        self.assertTrue(gk.is_protected_path("prod.env"))
        self.assertTrue(gk.is_protected_path("secrets.env"))

    def test_bug_credential_json_protected(self):
        """Fixed in 2.2.0: credentials.json / service-account.json are not protected."""
        self.assertTrue(gk.is_protected_path("credentials.json"))
        self.assertTrue(gk.is_protected_path("service-account.json"))


# ======================================================================
class MaskSubstituteTests(unittest.TestCase):
    def test_substitute_fills_and_reports_missing(self):
        out, missing = gk.substitute("a {{X}} b {{Y}}", {"X": "val"})
        self.assertEqual(out, "a val b {{Y}}")
        self.assertEqual(missing, ["Y"])

    def test_substitute_quote_is_shell_safe(self):
        out, _ = gk.substitute("echo {{X}}", {"X": "it's"}, quote=True)
        self.assertEqual(out, "echo 'it'\"'\"'s'")

    def test_mask_longest_first(self):
        self.assertEqual(gk.mask("abcdef", {"A": "abcdef", "B": "abc"}), "{{A}}")

    def test_bug_mask_short_value(self):
        """Fixed in 2.2.0: Values under 4 characters are not masked in command output (low)."""
        self.assertEqual(gk.mask("pin 482", {"PIN": "482"}), "pin {{PIN}}")

    def test_rewrite_longest_first(self):
        out = gk.rewrite_with_placeholders("ab abc", [("SHORT", "ab"), ("LONG", "abc")])
        self.assertEqual(out, "{{SHORT}} {{LONG}}")


# ======================================================================
class ImportTests(unittest.TestCase):
    def test_bug_import_vaults_numeric_password(self):
        """Fixed in 2.2.0: import treats KEY=12345 as a plain setting and leaves the password in the template."""
        root = tempfile.mkdtemp(prefix="gk-imp-")
        env = os.path.join(root, ".env")
        with open(env, "w") as f:
            f.write("PORT=5000\nDB_PASSWORD=12345\nNODE_ENV=production\n")
        with contextlib.redirect_stdout(io.StringIO()):
            gk.cmd_import(root, env)
        tpl = open(env + ".template").read()
        self.assertNotIn("12345", tpl)
        self.assertIn("PORT=5000", tpl)

    def test_import_moves_secret_and_keeps_settings(self):
        root = tempfile.mkdtemp(prefix="gk-imp2-")
        env = os.path.join(root, ".env")
        with open(env, "w") as f:
            f.write("PORT=5000\nDB_HOST=dummy-db.cluster-x7k2.eu-west-1.rds.amazonaws.com\nAPI_KEY=\"sk-live-abcdefghijklmnop\"\n")
        with contextlib.redirect_stdout(io.StringIO()):
            gk.cmd_import(root, env)
        tpl = open(env + ".template").read()
        self.assertIn("{{DB_HOST}}", tpl)
        self.assertIn("{{API_KEY}}", tpl)
        self.assertIn("PORT=5000", tpl)
        self.assertNotIn("sk-live", tpl)


# ======================================================================
class ProjectTestCase(unittest.TestCase):
    """Runs the real CLI and hooks in an isolated temp project with a fake clipboard and HOME."""

    def setUp(self):
        self.proj = tempfile.mkdtemp(prefix="gk-proj-")
        self.home = tempfile.mkdtemp(prefix="gk-home-")
        self.clip = os.path.join(tempfile.mkdtemp(prefix="gk-clip-"), "clip.txt")
        self.env = dict(os.environ)
        for k in ("CLAUDE_PROJECT_DIR", "GATEKEEPER_TEST_CHOICE", "GATEKEEPER_RULES"):
            self.env.pop(k, None)
        self.env.update({
            "GATEKEEPER_TESTING": "1", "GATEKEEPER_NO_DIALOG": "1", "GATEKEEPER_NO_AUTOSEND": "1", "GK_CLIP_FILE": self.clip,
            "HOME": self.home, "GATEKEEPER_TICKET_DIR": tempfile.mkdtemp(prefix="gk-tickets-"), "PATH": FAKE_BIN + os.pathsep + "/usr/bin:/bin:/usr/sbin:/sbin",
        })

    def cli(self, args, stdin=None):
        p = subprocess.run([sys.executable, VAULT] + args, input=stdin, capture_output=True, text=True,
                           cwd=self.proj, env=self.env, timeout=60)
        return p.returncode, p.stdout, p.stderr

    def hook(self, name, payload):
        payload = dict(payload)
        payload.setdefault("cwd", self.proj)
        payload.setdefault("session_id", "test-session")
        rc, out, err = self.cli([name], json.dumps(payload))
        self.assertEqual(rc, 0, err)
        return json.loads(out) if out.strip() else None

    def prompt(self, text):
        return self.hook("hook-prompt", {"prompt": text})

    def decision(self, tool, tool_input):
        r = self.hook("hook-tool", {"tool_name": tool, "tool_input": tool_input})
        return None if r is None or "updatedInput" in r["hookSpecificOutput"] else r["hookSpecificOutput"]["permissionDecision"]

    def clip_text(self):
        return open(self.clip).read() if os.path.exists(self.clip) else ""

    def vault(self):
        return read_vault(self.proj, self.env)

    def store(self, name, value):
        rc, _, err = self.cli(["set", name], stdin=value)
        self.assertEqual(rc, 0, err)

    def init(self):
        self.assertEqual(self.cli(["init"])[0], 0)


# ======================================================================
class PromptHookTests(ProjectTestCase):
    def test_ip_blocked_and_rewritten_to_clipboard(self):
        r = self.prompt("server ip - 78.23.42.3 is down")
        self.assertEqual(r["decision"], "block")
        self.assertIn("server ip - {{SERVER_IP}} is down", self.clip_text())
        self.assertEqual(self.vault()["SERVER_IP"], "78.23.42.3")

    def test_leading_spaces_still_blocked(self):
        self.assertEqual(self.prompt("   ip 78.23.42.3")["decision"], "block")

    def test_same_value_twice_single_entry(self):
        self.prompt("78.23.42.3 and 78.23.42.3 again")
        self.assertEqual(list(self.vault().values()).count("78.23.42.3"), 1)
        self.assertEqual(self.clip_text().count("{{SERVER_IP}}"), 2)

    def test_two_values_get_two_names(self):
        self.prompt("78.23.42.3 and 78.23.42.4")
        self.assertEqual(len(self.vault()), 2)

    def test_known_value_reuses_name(self):
        self.prompt("ip 78.23.42.3")
        r = self.prompt("ip 78.23.42.3 again")
        self.assertIn("already in vault", r["reason"])

    def test_placeholder_version_passes_after_block(self):
        self.prompt("ip 78.23.42.3")
        r = self.prompt(self.clip_text().strip())
        self.assertIsNotNone(r)
        self.assertNotEqual(r.get("decision"), "block")
        self.assertIn("additionalContext", r["hookSpecificOutput"])

    def test_guard_off_tag_sends_unchanged(self):
        self.assertIsNone(self.prompt("#guard-off ip 78.23.42.3"))

    def test_bug_offline_word_does_not_bypass(self):
        """Fixed in 2.2.0: '#guard-offline ...' starts with the bypass tag '#guard-off' and skips the guard entirely."""
        r = self.prompt("#guard-offline server 78.23.42.3 is down")
        self.assertIsNotNone(r)
        self.assertEqual(r.get("decision"), "block")

    def test_manual_mode_asks_for_rewrite(self):
        self.cli(["mode", "manual"])
        r = self.prompt("DB_PASSWORD=hunter22x please fix login")
        self.assertIn("Send your message again using the placeholders", r["reason"])

    def test_mode_off_passes_everything(self):
        self.cli(["mode", "off"])
        r = self.prompt("ip 78.23.42.3")
        self.assertTrue(r is None or r.get("decision") != "block")

    def test_guard_auto_tag_switches_mode(self):
        self.prompt("#guard-auto ip 78.23.42.3")
        self.assertEqual(json.load(open(os.path.join(self.proj, ".gatekeeper", "config.json")))["mode"], "auto")

    def test_guard_allow_tag_consumes_message_and_unblocks(self):
        r = self.prompt("#guard-allow 203.0.113.9")
        self.assertEqual(r["decision"], "block")
        self.assertIsNone(self.prompt("ip 203.0.113.9"))

    def test_guard_unallow_restores_block(self):
        self.prompt("#guard-allow 203.0.113.9")
        self.prompt("#guard-unallow 203.0.113.9")
        self.assertEqual(self.prompt("ip 203.0.113.9")["decision"], "block")

    def test_guard_allow_without_args_shows_usage(self):
        self.assertIn("Usage", self.prompt("#guard-allow")["reason"])

    def test_guard_protect_table_and_bad_category(self):
        self.assertIn("Gatekeeper protects", self.prompt("#guard-protect")["reason"])
        self.assertIn("Usage", self.prompt("#guard-protect nope on")["reason"])

    def test_bug_guard_allow_com_then_aws_still_blocked(self):
        """Fixed in 2.2.0: End to end: '#guard-allow com' must not switch off detection of RDS endpoints."""
        self.prompt("#guard-allow com")
        r = self.prompt("db is mydb.abc123xyz.eu-west-1.rds.amazonaws.com")
        self.assertIsNotNone(r)
        self.assertEqual(r.get("decision"), "block")

    def test_ask_question_about_value_does_not_expose(self):
        self.prompt("ip 78.23.42.3")  # store a value first, so there is something to ask about
        r = self.prompt("what is the server ip?")
        self.assertIn("Do NOT look it up", r["hookSpecificOutput"]["additionalContext"])

    def test_plain_code_passes(self):
        self.assertIsNone(self.prompt("fix the bug in src/index.ts and run npm test"))


# ======================================================================
class ToolHookTests(ProjectTestCase):
    def setUp(self):
        super().setUp()
        self.init()
        self.store("PW", "hunter22x")
        self.store("SERVER_IP", "78.23.42.3")

    def test_read_dotenv_denied(self):
        self.assertEqual(self.decision("Read", {"file_path": ".env"}), "deny")

    def test_read_example_allowed(self):
        self.assertIsNone(self.decision("Read", {"file_path": ".env.example"}))

    def test_read_vault_and_revealed_denied(self):
        self.assertEqual(self.decision("Read", {"file_path": ".gatekeeper/vault.json"}), "deny")
        self.assertEqual(self.decision("Read", {"file_path": ".gatekeeper/last-reply.revealed.md"}), "deny")

    def test_grep_into_env_denied(self):
        self.assertEqual(self.decision("Grep", {"pattern": "x", "path": ".env"}), "deny")

    def test_bash_cat_env_denied(self):
        self.assertEqual(self.decision("Bash", {"command": "cat .env"}), "deny")

    def test_bash_env_dump_denied(self):
        self.assertEqual(self.decision("Bash", {"command": "printenv"}), "deny")
        self.assertEqual(self.decision("Bash", {"command": "env | grep KEY"}), "deny")

    def test_bash_python_open_env_denied(self):
        self.assertEqual(self.decision("Bash", {"command": "python3 -c 'print(open(\".env\").read())'"}), "deny")

    def test_bash_vault_value_in_command_denied(self):
        self.assertEqual(self.decision("Bash", {"command": "curl -u u:hunter22x https://x"}), "deny")

    def test_bash_normal_command_allowed(self):
        self.assertIsNone(self.decision("Bash", {"command": "ls -la && npm test"}))

    def test_bash_vault_run_is_allowed(self):
        self.assertIsNone(self.decision("Bash", {"command": "python3 .gatekeeper/vault.py run -- \"echo {{PW}}\""}))

    def test_bash_rules_and_set_denied(self):
        self.assertEqual(self.decision("Bash", {"command": "python3 .gatekeeper/vault.py rules show"}), "deny")
        self.assertEqual(self.decision("Bash", {"command": "python3 .gatekeeper/vault.py set NEW"}), "deny")
        self.assertEqual(self.decision("Bash", {"command": "python3 .gatekeeper/vault.py last"}), "deny")

    def test_bug_glob_env_bypass(self):
        """Fixed in 2.2.0: 'cat .en?' reads .env; the literal-name check does not see the glob."""
        self.assertEqual(self.decision("Bash", {"command": "cat .en?"}), "deny")

    def test_bug_glob_revealed_file_bypass(self):
        """Fixed in 2.2.0: 'cat .gatekeeper/*.md' prints last-reply.revealed.md (real values) to Claude."""
        self.assertEqual(self.decision("Bash", {"command": "cat .gatekeeper/*.md"}), "deny")

    def test_bug_vault_run_early_return_bypass(self):
        """Fixed in 2.2.0: Any command containing 'vault.py list' skips every check, so this reads .env."""
        self.assertEqual(self.decision("Bash", {"command": "cat .env; python3 .gatekeeper/vault.py list"}), "deny")

    def test_bug_vault_doctor_and_chain_bypass(self):
        """Fixed in 2.2.0: Same early-return bypass with '&&'."""
        self.assertEqual(self.decision("Bash", {"command": "python3 .gatekeeper/vault.py doctor && cat .env"}), "deny")

    def test_bug_rules_hidden_behind_vault_list(self):
        """Fixed in 2.2.0: 'vault.py rules' is denied on its own but runs when chained after 'vault.py list'."""
        self.assertEqual(self.decision("Bash", {"command": "python3 .gatekeeper/vault.py list; python3 .gatekeeper/vault.py rules"}), "deny")

    def test_bug_raw_secret_in_command_not_checked(self):
        """Fixed in 2.2.0: A real IP typed into a command (not in the vault) passes; only vault values are checked."""
        self.assertEqual(self.decision("Bash", {"command": "ssh root@198.51.100.23 uptime"}), "deny")

    def test_bug_agent_can_allowlist_value(self):
        """Fixed in 2.2.0: Claude runs 'vault.py allow' and un-gatekeeps a value. Allow is for the user's #guard-allow."""
        self.assertEqual(self.decision("Bash", {"command": "python3 .gatekeeper/vault.py allow 78.23.42.3"}), "deny")

    def test_bug_agent_can_turn_guard_off_via_mode(self):
        """Fixed in 2.2.0: Claude runs 'vault.py mode off' and disables the guard for the project."""
        self.assertEqual(self.decision("Bash", {"command": "python3 .gatekeeper/vault.py mode off"}), "deny")

    def test_bug_agent_can_change_protection(self):
        """Fixed in 2.2.0: Claude runs 'vault.py protect ips off'."""
        self.assertEqual(self.decision("Bash", {"command": "python3 .gatekeeper/vault.py protect ips off"}), "deny")

    def test_bug_agent_can_write_config_json(self):
        """Fixed in 2.2.0: Write .gatekeeper/config.json sets "mode": "off" with no check."""
        self.assertEqual(self.decision("Write", {"file_path": ".gatekeeper/config.json", "content": "{}"}), "deny")

    def test_bug_agent_can_edit_allowlist(self):
        """Fixed in 2.2.0: Edit .gatekeeper/guard-allow.txt adds an exemption with no check."""
        self.assertEqual(self.decision("Edit", {"file_path": ".gatekeeper/guard-allow.txt", "old_string": "", "new_string": "x"}), "deny")

    def test_bug_write_with_vault_value_content(self):
        """Fixed in 2.2.0: Write checks file paths only; content containing a vault value is allowed."""
        self.assertEqual(self.decision("Write", {"file_path": "notes.txt", "content": "pw is hunter22x"}), "deny")

    def test_bug_rendered_output_readable_by_claude(self):
        """Fixed in 2.2.0: render writes real values into any file, and Read allows it (e.g. config.local.json)."""
        tpl = os.path.join(self.proj, "tpl.json")
        with open(tpl, "w") as f:
            f.write('{"password": "{{PW}}"}')
        self.assertEqual(self.cli(["render", "tpl.json", "config.local.json"])[0], 0)
        self.assertEqual(self.decision("Read", {"file_path": "config.local.json"}), "deny")

    def test_mode_off_allows_everything(self):
        self.cli(["mode", "off"])
        self.assertIsNone(self.decision("Read", {"file_path": ".env"}))


# ======================================================================
class CliTests(ProjectTestCase):
    def setUp(self):
        super().setUp()
        self.init()

    def test_init_is_idempotent_and_gitignores(self):
        self.cli(["init"])
        gi = open(os.path.join(self.proj, ".gitignore")).read()
        self.assertEqual(gi.count(".gatekeeper/vault.json"), 1)
        self.assertIn(".env", gi.splitlines())
        self.assertIn("vault.json", open(os.path.join(self.proj, ".gatekeeper", ".gitignore")).read())

    def test_set_from_stdin_list_shows_names_only(self):
        self.store("SERVER_IP", "78.23.42.3")
        rc, out, _ = self.cli(["list"])
        self.assertEqual(out.strip(), "{{SERVER_IP}}")
        self.assertNotIn("78.23.42.3", out)

    def test_set_rejects_bad_name_and_empty(self):
        self.assertEqual(self.cli(["set", "lower"], stdin="x123456")[0], 2)
        self.assertEqual(self.cli(["set", "GOOD"], stdin="")[0], 2)

    def test_vault_file_is_mode_600(self):
        self.store("SERVER_IP", "78.23.42.3")
        mode = stat.S_IMODE(os.stat(os.path.join(self.proj, ".gatekeeper", "vault.enc.json")).st_mode)
        self.assertEqual(mode, 0o600)

    def test_remove(self):
        self.store("SERVER_IP", "78.23.42.3")
        self.cli(["remove", "SERVER_IP"])
        self.assertEqual(self.cli(["list"])[1].strip(), "Vault is empty.")

    def test_run_masks_output(self):
        self.store("SERVER_IP", "78.23.42.3")
        rc, out, _ = self.cli(["run", "--", "echo {{SERVER_IP}}"])
        self.assertEqual((rc, out), (0, "{{SERVER_IP}}\n"))

    def test_run_env_var_masked(self):
        self.store("SERVER_IP", "78.23.42.3")
        self.assertEqual(self.cli(["run", "--", "echo $SERVER_IP"])[1], "{{SERVER_IP}}\n")

    def test_run_quoting_round_trip(self):
        self.store("PW", "it's\"x$y")
        rc, out, err = self.cli(["run", "--", "printf '%s' {{PW}} | wc -c | tr -d ' '"])
        self.assertEqual((rc, out.strip()), (0, "8"), err)

    def test_run_missing_placeholder_fails(self):
        rc, _, err = self.cli(["run", "--", "echo {{NOPE}}"])
        self.assertEqual(rc, 2)
        self.assertIn("NOPE", err)

    def test_bug_run_base64_output_masked(self):
        """Fixed in 2.2.0: Output masking only matches the raw value: base64 of the secret comes back unmasked."""
        self.store("PW", "hunter22x")
        out = self.cli(["run", "--", "printf '%s' {{PW}} | base64"])[1]
        self.assertNotIn("aHVudGVyMjJ4", out)

    def test_bug_run_short_secret_output_masked(self):
        """Fixed in 2.2.0: A 3-character secret printed by a command is not masked (low)."""
        self.store("PIN", "482")
        out = self.cli(["run", "--", "echo $PIN"])[1]
        self.assertEqual(out.strip(), "{{PIN}}")

    def test_render_fills_file_and_hides_stdout(self):
        self.store("PW", "hunter22x")
        with open(os.path.join(self.proj, "tpl.txt"), "w") as f:
            f.write("PW={{PW}}\n")
        rc, out, _ = self.cli(["render", "tpl.txt", "out.txt"])
        self.assertEqual(rc, 0)
        self.assertNotIn("hunter22x", out)
        self.assertEqual(open(os.path.join(self.proj, "out.txt")).read(), "PW=hunter22x\n")

    def test_scan_hides_values(self):
        with open(os.path.join(self.proj, "doc.md"), "w") as f:
            f.write("server 78.23.42.3 and db mydb.abc123xyz.eu-west-1.rds.amazonaws.com\n")
        rc, out, _ = self.cli(["scan", "doc.md"])
        self.assertEqual(rc, 1)
        self.assertIn("SERVER_IP", out)
        self.assertNotIn("78.23.42.3", out)
        self.assertNotIn("abc123xyz", out)

    def test_scan_clean_file(self):
        with open(os.path.join(self.proj, "clean.md"), "w") as f:
            f.write("hello world\n")
        self.assertEqual(self.cli(["scan", "clean.md"])[0], 0)

    def test_mask_file_replaces_values(self):
        self.store("SERVER_IP", "78.23.42.3")
        p = os.path.join(self.proj, "leak.txt")
        with open(p, "w") as f:
            f.write("host=78.23.42.3\n")
        self.cli(["mask", "leak.txt"])
        self.assertEqual(open(p).read(), "host={{SERVER_IP}}\n")

    def test_envset_writes_without_printing(self):
        self.store("DB_HOST", "dummy-db.cluster0.ab1cd.mongodb.net")
        rc, out, _ = self.cli(["envset", "MONGODB_URI", "mongodb://{{DB_HOST}}:27017/app"])
        self.assertEqual(rc, 0)
        self.assertNotIn("dummy-db", out)
        env = open(os.path.join(self.proj, ".env")).read()
        self.assertEqual(env, "MONGODB_URI=mongodb://dummy-db.cluster0.ab1cd.mongodb.net:27017/app\n")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.proj, ".env")).st_mode), 0o600)

    def test_envset_rejects_path_bad_key_and_unknown_placeholder(self):
        self.assertEqual(self.cli(["envset", "X", "y", "../.env"])[0], 2)
        self.assertEqual(self.cli(["envset", "1BAD", "y"])[0], 2)
        self.assertEqual(self.cli(["envset", "X", "{{NOPE}}"])[0], 2)

    def test_allow_rejects_placeholder_and_allows_value(self):
        self.assertEqual(self.cli(["allow", "{{SERVER_IP}}"])[0], 2)
        self.assertEqual(self.cli(["allow", "203.0.113.9"])[0], 0)
        self.assertIsNone(self.prompt("ip 203.0.113.9"))

    def test_protect_roundtrip_and_status(self):
        self.cli(["protect", "ips", "off"])
        self.assertRegex(self.cli(["status"])[1], r"ips\s+off")

    def test_mode_validation(self):
        self.assertEqual(self.cli(["mode", "bogus"])[0], 2)
        self.assertIn("Secrets guard mode: manual", self.cli(["mode", "manual"])[1])

    def test_disable_then_enable_restores_previous_mode(self):
        self.cli(["mode", "manual"])
        self.cli(["disable"])
        self.cli(["enable"])
        self.assertEqual(json.load(open(os.path.join(self.proj, ".gatekeeper", "config.json")))["mode"], "manual")

    def test_bug_version_string_matches_release(self):
        """'vault.py version' matches the plugin's release (it was stuck at 2.0.1)."""
        self.assertEqual(self.cli(["version"])[1].strip(), PLUGIN_VERSION)

    def test_bug_corrupt_vault_not_silently_overwritten(self):
        """Fixed in 2.2.0: A corrupt vault.json loads as empty, so the next 'set' overwrites it and loses every secret."""
        vp = os.path.join(self.proj, ".gatekeeper", "vault.json")
        with open(vp, "w") as f:
            f.write("{not json")
        rc, _, _ = self.cli(["set", "NEW"], stdin="x123456")
        backups = [p for p in glob.glob(os.path.join(self.proj, ".gatekeeper", "vault.json*")) if p != vp]
        self.assertTrue(rc != 0 or backups, "corrupt vault was overwritten with no backup")

    def test_bug_lowercase_key_lost_on_next_save(self):
        """Fixed in 2.2.0: load_vault drops keys that are not UPPER_SNAKE_CASE, and the next save deletes them."""
        vp = os.path.join(self.proj, ".gatekeeper", "vault.json")
        with open(vp, "w") as f:
            json.dump({"server_ip": "78.23.42.3"}, f)
        self.store("NEW", "x123456")
        self.assertIn("server_ip", read_vault(self.proj, self.env, with_extra=True))


# ======================================================================
class DisplayStopSessionTests(ProjectTestCase):
    def setUp(self):
        super().setUp()
        self.init()
        self.store("SERVER_IP", "78.23.42.3")

    def display(self, delta):
        rc, out, err = self.cli(["hook-display"], json.dumps({"delta": delta, "cwd": self.proj}))
        self.assertEqual(rc, 0, err)
        return json.loads(out) if out.strip() else None

    def test_display_swaps_placeholders_for_user(self):
        r = self.display("ip {{SERVER_IP}}")
        self.assertEqual(r["hookSpecificOutput"]["displayContent"], "ip 78.23.42.3")

    def test_display_silent_when_hide_turn(self):
        cfg = os.path.join(self.proj, ".gatekeeper", "config.json")
        c = json.load(open(cfg))
        c["hide_turn"] = True
        json.dump(c, open(cfg, "w"))
        self.assertIsNone(self.display("ip {{SERVER_IP}}"))

    def test_display_silent_when_off(self):
        self.cli(["mode", "off"])
        self.assertIsNone(self.display("ip {{SERVER_IP}}"))

    def test_stop_writes_revealed_file_with_mode_600(self):
        self.cli(["hook-stop"], json.dumps({"last_assistant_message": "ssh {{SERVER_IP}}", "cwd": self.proj}))
        p = os.path.join(self.proj, ".gatekeeper", "last-reply.revealed.md")
        self.assertIn("78.23.42.3", open(p).read())
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)

    def test_stop_clears_hide_turn(self):
        cfg = os.path.join(self.proj, ".gatekeeper", "config.json")
        c = json.load(open(cfg))
        c["hide_turn"] = True
        json.dump(c, open(cfg, "w"))
        self.cli(["hook-stop"], json.dumps({"last_assistant_message": "no placeholders", "cwd": self.proj}))
        self.assertNotIn("hide_turn", json.load(open(cfg)))

    def test_session_context_has_names_not_values(self):
        rc, out, _ = self.cli(["hook-session"], json.dumps({"cwd": self.proj, "session_id": "s"}))
        ctx = json.loads(out)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("{{SERVER_IP}}", ctx)
        self.assertNotIn("78.23.42.3", ctx)

    def test_session_refreshes_project_copy(self):
        self.cli(["hook-session"], json.dumps({"cwd": self.proj, "session_id": "s"}))
        self.assertTrue(os.path.exists(os.path.join(self.proj, ".gatekeeper", "vault.py")))

    def test_session_without_setup_says_so(self):
        other = tempfile.mkdtemp(prefix="gk-nosetup-")
        rc, out, _ = self.cli(["hook-session"], json.dumps({"cwd": other, "session_id": "s"}))
        self.assertIn("isn't set up", json.loads(out)["hookSpecificOutput"]["additionalContext"])


# ======================================================================
DUMMY_BLOCK = [
    ("https://dummy-db.cluster-x7k2.eu-west-1.rds.amazonaws.com:5432/app", "dummy-db.cluster-x7k2"),
    ("postgresql://dbuser:dbpass123@dummy-db.neon.tech/app", "dbpass123"),
    ("https://dummy-alb-1.ap-south-1.elb.amazonaws.com/health", "dummy-alb-1"),
    ("http://203.0.113.77:8080/status", "203.0.113.77"),
    ("ssh deploy@198.51.100.23 'uptime'", "198.51.100.23"),
    ("node 10.0.12.5 is the worker", "10.0.12.5"),
    ("mongodb+srv://app:apppw@cluster0.ab1cd.mongodb.net/db", "apppw"),
    ("call https://api.dummy-shop.io/v1/orders now", "api.dummy-shop.io"),
    ("redis://dummy-cache.abc123.0001.aps1.cache.amazonaws.com:6379", "dummy-cache.abc123"),
    ("api.acmecorp.in is down", "acmecorp.in"),
]
DUMMY_ALLOW = [
    "see https://github.com/acme/repo for details",
    "read https://docs.python.org/3/library/json.html",
    "stripe docs https://api.stripe.com/v1/charges",
    "run the dev server at http://localhost:3000/api",
    "loopback http://127.0.0.1:8000/x is fine",
    "search https://www.google.com/search?q=dummy",
    "mail admin@gmail.com about it",
    "needs version 1.2.3.4 of the lib",
]


class DummyUrlTests(ProjectTestCase):
    """Dummy URLs: each blocked one must be rewritten to placeholders, and the rewritten message must
    then pass. Each allowed one must go through untouched."""

    def setUp(self):
        super().setUp()
        self.init()

    def test_dummy_urls_blocked_rewritten_and_resend_passes(self):
        for text, secret_part in DUMMY_BLOCK:
            with self.subTest(text=text):
                r = self.prompt(text)
                self.assertIsNotNone(r, "not blocked")
                self.assertEqual(r["decision"], "block")
                clip = self.clip_text()
                self.assertNotIn(secret_part, clip, "real value still in rewritten message: %r" % clip)
                self.assertIn("{{", clip)
                again = self.prompt(clip.strip())
                self.assertIsNotNone(again)
                self.assertNotEqual(again.get("decision"), "block", "rewritten message still blocked")

    def test_dummy_urls_allowed_pass_through(self):
        for text in DUMMY_ALLOW:
            with self.subTest(text=text):
                self.assertIsNone(self.prompt(text))

    def test_dummy_url_end_to_end_with_local_server(self):
        """Block a dummy hostname, then use the placeholder in a real curl through vault.py run.
        A local server stands in for the host; curl --resolve points the dummy name at 127.0.0.1."""

        class Echo(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = ("host=%s" % self.headers.get("Host")).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Echo)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            self.assertEqual(self.prompt("api is dummy-api.acmecorp.in").get("decision"), "block")
            self.assertIn("{{DOMAIN}}", self.clip_text())
            cmd = ("curl -s --resolve {{DOMAIN}}:%d:127.0.0.1 http://{{DOMAIN}}:%d/ping" % (port, port))
            rc, out, err = self.cli(["run", "--", cmd])
            self.assertEqual(rc, 0, err)
            self.assertEqual(out, "host={{DOMAIN}}:%d\n" % port)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
