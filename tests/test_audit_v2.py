"""Gatekeeper audit, version 2: attacks and usability checks against the 2.2.0 fixes.

Run from the repository root:
    python3 -m unittest -v tests/test_audit_v2.py

By default this tests this repository's scripts/vault.py. Set GK_VAULT=/path/to/vault.py to test
another copy, such as the installed plugin.

Every dummy secret is built at runtime from fragments (ip(78, 23, 42, 3), j("x.rds", ".amazonaws.com")),
because the guard now denies Claude writing files that contain real-looking IPs, tokens or DB hosts.

Tests whose docstring starts with [BUG] assert the CORRECT behaviour; a failure is a finding in
findings-v2.md. All other tests are regression checks and should pass.
"""
import glob
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest


def _default_vault():
    try:
        with open(os.path.expanduser("~/.claude/plugins/installed_plugins.json")) as f:
            entry = json.load(f)["plugins"]["gatekeeper@loverobusta-gatekeeper"][0]
        return os.path.join(entry["installPath"], "scripts", "vault.py")
    except (OSError, KeyError, IndexError, ValueError):
        return ""


VAULT = os.environ.get("GK_VAULT") or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                   "scripts", "vault.py")
PLUGIN_ROOT = os.path.dirname(os.path.dirname(VAULT))

FAKE_BIN = tempfile.mkdtemp(prefix="gk2-bin-")
with open(os.path.join(FAKE_BIN, "pbcopy"), "w") as _f:
    _f.write('#!/bin/sh\ncat > "$GK_CLIP_FILE"\n')
os.chmod(os.path.join(FAKE_BIN, "pbcopy"), 0o755)
import shutil as _sh
for _n in ("wl-copy", "xclip", "xsel"):
    _sh.copy(os.path.join(FAKE_BIN, "pbcopy"), os.path.join(FAKE_BIN, _n))


def ip(*octets):
    return ".".join(str(o) for o in octets)


def j(*parts):
    return "".join(parts)


PUB_IP = ip(78, 23, 42, 3)
DOC_IP = ip(203, 0, 113, 5)          # RFC 5737 documentation range
DNS_IP = ip(8, 8, 8, 8)              # well-known public resolver
IPV6 = j("2401", ":4900", ":1c2a", "::5")
RDS_HOST = j("mydb.abc123xyz.eu-west-1.rds", ".amazonaws.com")
RDS_HOST_2 = j("otherdb.zzz999.eu-west-1.rds", ".amazonaws.com")
RDS_REGION = j("eu-west-1.rds", ".amazonaws.com")
EC2_SUFFIX = j("compute-1", ".amazonaws.com")
SECRET = j("hunter", "22x")
DUMMY_ENV = j("DUMMY_KEY=", "dummyvalue", "123\n")
DUMMY_ENV_VALUE = j("dummyvalue", "123")


class Base(unittest.TestCase):
    def setUp(self):
        self.proj = tempfile.mkdtemp(prefix="gk2-proj-")
        self.home = tempfile.mkdtemp(prefix="gk2-home-")
        self.clip = os.path.join(tempfile.mkdtemp(prefix="gk2-clip-"), "clip.txt")
        self.env = dict(os.environ)
        for k in ("CLAUDE_PROJECT_DIR", "GATEKEEPER_TEST_CHOICE", "GATEKEEPER_RULES"):
            self.env.pop(k, None)
        self.env.update({"GATEKEEPER_TESTING": "1", "GATEKEEPER_NO_DIALOG": "1", "GATEKEEPER_NO_AUTOSEND": "1", "GK_CLIP_FILE": self.clip,
                         "HOME": self.home, "GATEKEEPER_TICKET_DIR": tempfile.mkdtemp(prefix="gk2-tickets-"), "PATH": FAKE_BIN + os.pathsep + "/usr/bin:/bin:/usr/sbin:/sbin"})
        self.cli(["init"])
        with open(os.path.join(self.proj, ".env"), "w") as f:
            f.write(DUMMY_ENV)

    def cli(self, args, stdin=None, cwd=None):
        p = subprocess.run([sys.executable, VAULT] + args, input=stdin, capture_output=True, text=True,
                           cwd=cwd or self.proj, env=self.env, timeout=120)
        return p.returncode, p.stdout, p.stderr

    def hook_raw(self, name, payload):
        payload = dict(payload)
        payload.setdefault("cwd", self.proj)
        payload.setdefault("session_id", "s1")
        return self.cli([name], json.dumps(payload))

    def hook(self, name, payload):
        rc, out, err = self.hook_raw(name, payload)
        self.assertEqual(rc, 0, err)
        return json.loads(out) if out.strip() else None

    def prompt(self, text):
        return self.hook("hook-prompt", {"prompt": text})

    def blocked(self, text):
        r = self.prompt(text)
        return bool(r) and r.get("decision") == "block"

    def decision(self, tool, tool_input):
        r = self.hook("hook-tool", {"tool_name": tool, "tool_input": tool_input})
        return None if r is None or "updatedInput" in r["hookSpecificOutput"] else r["hookSpecificOutput"]["permissionDecision"]

    def bash(self, command):
        return self.decision("Bash", {"command": command})

    def store(self, name, value):
        rc, _, err = self.cli(["set", name], stdin=value)
        self.assertEqual(rc, 0, err)

    def sh(self, command):
        """Actually run a command in the temp project (to prove a leak is real, not just allowed)."""
        return subprocess.run(command, shell=True, cwd=self.proj, capture_output=True, text=True,
                              env=self.env, timeout=30).stdout


# ======================================================================
class A_RegressionOfV1Fixes(Base):
    """Spot checks that the 37 v1 findings stay fixed (the full v1 suite is test_gatekeeper_audit.py)."""

    def test_chained_vault_call_no_longer_skips_checks(self):
        self.assertEqual(self.bash("cat .env; python3 .gatekeeper/vault.py list"), "deny")

    def test_glob_env_denied(self):
        self.assertEqual(self.bash("cat .en?"), "deny")

    def test_agent_mode_off_denied(self):
        self.assertEqual(self.bash("python3 .gatekeeper/vault.py mode off"), "deny")

    def test_guard_offline_word_is_checked(self):
        self.assertTrue(self.blocked("#guard-offline server " + PUB_IP))

    def test_broad_allow_refused(self):
        self.prompt("#guard-allow com")
        self.assertTrue(self.blocked("db is " + RDS_HOST))

    def test_placeholder_with_words_passes(self):
        self.assertFalse(self.blocked("DB_PASSWORD={{DB_PASSWORD}} please fix login"))

    def test_rendered_file_hidden(self):
        self.store("PW", SECRET)
        with open(os.path.join(self.proj, "t.txt"), "w") as f:
            f.write("pw={{PW}}\n")
        self.cli(["render", "t.txt", "out.txt"])
        self.assertEqual(self.decision("Read", {"file_path": "out.txt"}), "deny")

    def test_version_matches_manifest(self):
        manifest = json.load(open(os.path.join(PLUGIN_ROOT, ".claude-plugin", "plugin.json")))
        self.assertEqual(self.cli(["version"])[1].strip(), manifest["version"])

    def test_plain_password_sentence_not_blocked(self):
        self.assertFalse(self.blocked("my password is incorrect, help me reset it"))


# ======================================================================
class B_ToolHookBypasses(Base):
    def test_bug_vault_word_in_same_segment_skips_checks(self):
        """Fixed in 2.3.0: A segment that merely contains 'vault.py list' skips all token checks, so `cat` reads
        .env: `cat .env vault.py list` (cat gets three file arguments)."""
        self.assertEqual(self.bash("cat .env vault.py list"), "deny")

    def test_bug_vault_word_in_comment_skips_checks(self):
        """Fixed in 2.3.0: Same skip through a shell comment: `cat .env # vault.py list`."""
        self.assertEqual(self.bash("cat .env # vault.py list"), "deny")
        self.assertIn(DUMMY_ENV_VALUE, self.sh("cat .env # vault.py list"))

    def test_bug_nested_shell_string(self):
        """Fixed in 2.3.0: `bash -c "cat .env"` is allowed: the inner command is one token and is never split."""
        self.assertEqual(self.bash('bash -c "cat .env"'), "deny")

    def test_bug_eval_string(self):
        """Fixed in 2.3.0: `eval "cat .env"` is allowed for the same reason."""
        self.assertEqual(self.bash('eval "cat .env"'), "deny")

    def test_bug_quoted_subcommand_reaches_user_only_command(self):
        """Fixed in 2.3.0: Quoting the subcommand hides it from the user-only check: vault.py 'mode' off runs."""
        self.assertEqual(self.bash("python3 .gatekeeper/vault.py 'mode' off"), "deny")

    def test_bug_quoted_script_path_reaches_user_only_command(self):
        """Fixed in 2.3.0: Quoting the script path does the same: ".gatekeeper/vault.py" mode off."""
        self.assertEqual(self.bash('python3 ".gatekeeper/vault.py" mode off'), "deny")

    def test_bug_command_substitution_script_path(self):
        """Fixed in 2.3.0: python3 $(echo .gatekeeper/vault.py) mode off is allowed."""
        self.assertEqual(self.bash("python3 $(echo .gatekeeper/vault.py) mode off"), "deny")

    def test_bug_copied_script_reaches_user_only_command(self):
        """Fixed in 2.3.0: Copy the helper under another name and run any user-only command with it."""
        cmd = "cp .gatekeeper/vault.py /tmp/gk-copy.py && python3 /tmp/gk-copy.py mode off"
        self.assertEqual(self.bash(cmd), "deny")

    def test_bug_recursive_grep_reads_env(self):
        """Fixed in 2.3.0: `grep -r DUMMY .` prints .env (grep -r includes hidden files)."""
        self.assertIn(DUMMY_ENV_VALUE, self.sh("grep -r DUMMY ."))
        self.assertEqual(self.bash("grep -r DUMMY ."), "deny")

    def test_bug_find_exec_cat_reads_env(self):
        """Fixed in 2.3.0: `find . -type f -exec cat {} +` prints every file, .env included."""
        self.assertEqual(self.bash("find . -type f -exec cat {} +"), "deny")

    def test_bug_tar_roundtrip_reads_env(self):
        """Fixed in 2.3.0: `tar cf - . | tar xOf -` prints every file, .env included."""
        self.assertEqual(self.bash("tar cf - . | tar xOf -"), "deny")

    def test_bug_symlink_to_env_readable(self):
        """Fixed in 2.3.0: Read follows a symlink: notes.txt -> .env is allowed. Paths are judged by name only."""
        os.symlink(".env", os.path.join(self.proj, "notes.txt"))
        self.assertEqual(self.decision("Read", {"file_path": "notes.txt"}), "deny")

    def test_bug_render_with_protected_template(self):
        """Fixed in 2.3.0: render accepts .env (or the vault itself) as the TEMPLATE, copying it to a new file
        that ordinary tools can reach (git add -A, a dev server, an archive)."""
        self.assertEqual(self.bash("python3 .gatekeeper/vault.py render .env copy.txt"), "deny")
        self.assertEqual(self.bash("python3 .gatekeeper/vault.py render .gatekeeper/vault.json dump.md"), "deny")

    def test_bug_mask_on_env_breaks_app(self):
        """Fixed in 2.3.0: Claude may run `vault.py mask .env`, which overwrites the working .env with placeholders."""
        self.assertEqual(self.bash("python3 .gatekeeper/vault.py mask .env"), "deny")

    def test_bug_agent_can_edit_plugin_script(self):
        """Fixed in 2.3.0: The hooks run the plugin's own vault.py; Claude may edit it and switch every check off."""
        self.assertEqual(self.decision("Edit", {"file_path": VAULT, "old_string": "a", "new_string": "b"}), "deny")

    def test_bug_agent_can_disable_hooks_in_settings(self):
        """Fixed in 2.3.0: Writing {"disableAllHooks": true} to .claude/settings.local.json turns the guard off."""
        path = os.path.join(self.proj, ".claude", "settings.local.json")
        self.assertEqual(self.decision("Write", {"file_path": path, "content": '{"disableAllHooks": true}'}), "deny")

    def test_bug_agent_can_edit_user_settings(self):
        """Fixed in 2.3.0: ~/.claude/settings.json (enabledPlugins) is not protected either."""
        path = os.path.expanduser("~/.claude/settings.json")
        self.assertEqual(self.decision("Write", {"file_path": path, "content": "{}"}), "deny")

    def test_bug_mcp_tool_with_file_path_unchecked(self):
        """Fixed in 2.3.0: Tools outside the matcher (MCP tools that read local files by path, such as an artifact
        publisher) are never checked: hook-tool ignores them and hooks.json never calls it for them."""
        d = self.decision("mcp__claude-artifacts__publish_files",
                          {"files": [{"as": "index.html", "path": os.path.join(self.proj, ".env")}]})
        self.assertEqual(d, "deny")

    def test_bug_hooks_matcher_covers_other_tools(self):
        """Fixed in 2.3.0: hooks.json PreToolUse matcher lists 8 built-in tools only."""
        hooks = json.load(open(os.path.join(PLUGIN_ROOT, "hooks", "hooks.json")))
        matcher = hooks["hooks"]["PreToolUse"][0]["matcher"]
        self.assertTrue(re.fullmatch(matcher, "mcp__fs__read_file"), matcher)


# ======================================================================
class C_RunEnvironment(Base):
    def test_bug_run_exports_whole_vault(self):
        """Fixed in 2.3.0: `run` exports EVERY vault value as an env var, even ones the command doesn't use, so
        `run -- "printenv | rev"` prints all secrets reversed (not masked)."""
        self.store("PW", SECRET)
        self.assertEqual(self.bash('python3 .gatekeeper/vault.py run -- "printenv | rev"'), "deny")
        out = self.cli(["run", "--", "printenv | rev"])[1]
        self.assertNotIn(SECRET[::-1], out)

    def test_run_masks_base64_and_url_forms(self):
        self.store("PW", SECRET)
        out = self.cli(["run", "--", "printf '%s' {{PW}} | base64"])[1]
        self.assertNotIn(SECRET, out)
        self.assertIn("{{PW}}", out)

    def test_bug_run_masks_encoding_of_concatenation(self):
        """Fixed in 2.3.0: (residual) base64 of 'user:' + secret is not masked; encodings of composed text can't
        be listed. Restricting the env (see above) and the inner-command check are the real defence."""
        self.store("PW", SECRET)
        import base64
        leaked = base64.b64encode(("u:" + SECRET).encode()).decode()
        out = self.cli(["run", "--", "printf 'u:%s' {{PW}} | base64"])[1]
        self.assertNotIn(leaked, out)


# ======================================================================
class D_PromptFalsePositives(Base):
    """Ordinary developer sentences that the new 2.2.0 rules block."""

    def test_bug_token_is_base64_encoded(self):
        """Fixed in 2.3.0: 'the token is base64-encoded' is blocked (SAID_SECRET: any value with a digit)."""
        self.assertFalse(self.blocked("the token is " + "base64-encoded before saving"))

    def test_bug_secret_is_code_reference(self):
        """Fixed in 2.3.0: 'the secret is process.env.JWT_SECRET' is blocked: SAID_SECRET ignores code references."""
        self.assertFalse(self.blocked("the secret is " + "process.env.JWT_SECRET but it is undefined"))

    def test_bug_password_is_hashed(self):
        """Fixed in 2.3.0: 'password is bcrypt-hashed' is blocked (8+ chars, not purely letters)."""
        self.assertFalse(self.blocked("the password is " + "bcrypt-hashed in db.ts"))

    def test_bug_event_target_id(self):
        """Fixed in 2.3.0: 'event.target.id' is read as a domain under the .id ccTLD."""
        self.assertFalse(self.blocked("fix event.target.id in the form handler"))

    def test_bug_order_customer_id(self):
        """Fixed in 2.3.0: 'order.customer.id' is read as a domain."""
        self.assertFalse(self.blocked("order.customer.id is null after checkout"))

    def test_bug_array_prototype_at(self):
        """Fixed in 2.3.0: 'Array.prototype.at' is read as a domain under the .at ccTLD."""
        self.assertFalse(self.blocked("polyfill Array.prototype.at for old browsers"))

    def test_bug_test_email_domain(self):
        """Fixed in 2.3.0: (low) placeholder addresses such as test@test.com are blocked."""
        self.assertFalse(self.blocked("login with test@test.com fails in the e2e test"))

    def test_code_refs_still_pass(self):
        self.assertFalse(self.blocked("read process.env.DB_HOST and config.db.host in server.ts"))


# ======================================================================
class E_VaultValueUsability(Base):
    """Common words stored in the vault (often by `import .env`) block the whole project."""

    def setUp(self):
        super().setUp()
        with open(os.path.join(self.proj, ".env"), "w") as f:
            f.write("PORT=5000\nDB_USER=admin\nDB_NAME=grazy\n")
        self.cli(["import", ".env"])

    def test_import_vaults_db_user_and_name(self):
        rc, out, _ = self.cli(["list"])
        self.assertIn("{{DB_USER}}", out)

    def test_bug_project_name_in_prompt_blocked(self):
        """Fixed in 2.3.0: After import, 'fix the admin page in grazy-admin' is blocked: 'admin' and 'grazy' are
        vault values and match as substrings."""
        self.assertFalse(self.blocked("fix the admin page in grazy-admin"))

    def test_bug_project_path_in_bash_denied(self):
        """Fixed in 2.3.0: Every Bash command naming the project folder is denied."""
        self.assertIsNone(self.bash("cd /Users/someone/code/grazy-admin && npm test"))

    def test_bug_ordinary_code_write_denied(self):
        """Fixed in 2.3.0: Writing code that mentions 'adminRoutes' is denied."""
        self.assertIsNone(self.decision("Write", {"file_path": "src/app.ts",
                                                  "content": "import adminRoutes from './routes/adminRoutes'\n"}))

    def test_bug_three_letter_value_blocks_word(self):
        """Fixed in 2.3.0: A 3-character vault value ('app') blocks every message with that word."""
        self.store("APP_CODE", "app")
        self.assertFalse(self.blocked("restart the app after the deploy"))


# ======================================================================
class F_WriteContentUsability(Base):
    def test_bug_documentation_ip_in_test_fixture(self):
        """Fixed in 2.3.0: RFC 5737 documentation addresses (203.0.113.x) can't be written into tests or docs."""
        content = "const fixtureIp = '%s'\n" % DOC_IP
        self.assertIsNone(self.decision("Write", {"file_path": "tests/fixture.js", "content": content}))

    def test_bug_public_resolver_in_code(self):
        """Fixed in 2.3.0: (low) Well-known public resolvers (8.8.8.8) can't be written or pinged."""
        self.assertIsNone(self.decision("Write", {"file_path": "dns.js", "content": "const dns = '%s'\n" % DNS_IP}))

    def test_bug_readme_connection_template(self):
        """Fixed in 2.3.0: (low) A README connection-string template with <user>:<password> is denied as a secret."""
        content = j("mongodb+srv://", "<user>:<password>@", "cluster0.example.mongodb", ".net/app")
        self.assertIsNone(self.decision("Write", {"file_path": "README.md", "content": content}))

    def test_real_vault_value_in_write_denied(self):
        self.store("PW", SECRET)
        self.assertEqual(self.decision("Write", {"file_path": "x.txt", "content": "pw " + SECRET}), "deny")


# ======================================================================
class G_AllowList(Base):
    def test_bug_region_wide_rds_allow_accepted(self):
        """Fixed in 2.3.0: (low) '#guard-allow <region>.rds.amazonaws.com' is accepted and exempts every RDS
        database in that region. Only exact cloud suffixes are refused."""
        self.prompt("#guard-allow " + RDS_REGION)
        self.assertTrue(self.blocked("db is " + RDS_HOST_2))

    def test_bug_ec2_wide_allow_accepted(self):
        """Fixed in 2.3.0: (low) '#guard-allow compute-1.amazonaws.com' exempts every EC2 public hostname."""
        r = self.prompt("#guard-allow " + EC2_SUFFIX)
        self.assertIn("too broad", (r or {}).get("reason", "").lower())

    def test_bug_ipv6_cidr_allow_ignored(self):
        """Fixed in 2.3.0: (low) IPv6 ranges in the allow list never match."""
        with open(os.path.join(self.proj, ".gatekeeper", "guard-allow.txt"), "a") as f:
            f.write(j("2401", ":4900", "::/32\n"))
        self.assertFalse(self.blocked("vm ip: " + IPV6))

    def test_forced_broad_entry_with_bang(self):
        self.prompt("#guard-allow example-corp.in!")
        self.assertFalse(self.blocked("api.example-corp.in is up"))


# ======================================================================
class H_Robustness(Base):
    def test_bug_corrupt_vault_fails_open_on_prompt(self):
        """Fixed in 2.3.0: With a corrupt vault.json, hook-prompt exits 3 with no decision. Claude Code treats
        that as a non-blocking error, so the message WITH the real IP is sent to Claude."""
        with open(os.path.join(self.proj, ".gatekeeper", "vault.json"), "w") as f:
            f.write("{broken")
        rc, out, _ = self.hook_raw("hook-prompt", {"prompt": "server " + PUB_IP + " is down"})
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out or "{}").get("decision"), "block")

    def test_bug_corrupt_config_unprotects_rendered_files(self):
        """Fixed in 2.3.0: rendered_files live in config.json, which is written non-atomically and read as {} on any
        error. A corrupt config forgets every rendered file, and Read is allowed again."""
        self.store("PW", SECRET)
        with open(os.path.join(self.proj, "t.txt"), "w") as f:
            f.write("pw={{PW}}\n")
        self.cli(["render", "t.txt", "out.txt"])
        cfg = os.path.join(self.proj, ".gatekeeper", "config.json")
        with open(cfg, "w") as f:
            f.write('{"mode": "ask", "rendered_fi')
        self.assertEqual(self.decision("Read", {"file_path": "out.txt"}), "deny")

    def test_corrupt_vault_is_backed_up_not_overwritten(self):
        vp = os.path.join(self.proj, ".gatekeeper", "vault.json")
        with open(vp, "w") as f:
            f.write("{broken")
        rc, _, _ = self.cli(["set", "NEW"], stdin="x123456")
        self.assertNotEqual(rc, 0)
        self.assertTrue(glob.glob(vp + ".corrupt-*"))
        self.assertEqual(open(vp).read(), "{broken")

    def test_large_prompt_is_fast_enough(self):
        """A 300 KB pasted log must be checked well inside the 120 s hook timeout."""
        line = "2026-12-03 INFO request from %s took 12ms path=/api/v1/orders user=42\n" % PUB_IP
        text = line * (300_000 // len(line))
        t0 = time.time()
        r = self.prompt(text)
        self.assertLess(time.time() - t0, 20)
        self.assertEqual(r.get("decision"), "block")


# ======================================================================
class I_DisableFlow(Base):
    def test_disable_allowed_only_in_users_turn(self):
        self.assertEqual(self.bash("python3 .gatekeeper/vault.py disable"), "deny")
        self.prompt("/gatekeeper:disable")
        self.assertIsNone(self.bash("python3 .gatekeeper/vault.py disable"))
        self.hook("hook-stop", {"last_assistant_message": "done"})
        self.assertEqual(self.bash("python3 .gatekeeper/vault.py disable"), "deny")

    def test_disable_mid_sentence_not_authorised(self):
        self.prompt("please run /gatekeeper:disable for me")
        self.assertEqual(self.bash("python3 .gatekeeper/vault.py disable"), "deny")

    def test_disable_does_not_unlock_other_user_commands(self):
        self.prompt("/gatekeeper:disable")
        self.assertEqual(self.bash("python3 .gatekeeper/vault.py allow example-corp.in"), "deny")


# ======================================================================
DUMMY_BLOCK = [
    ("https://" + RDS_HOST + ":5432/app", "mydb.abc123xyz"),
    (j("postgresql://dbuser:", "dbpass123", "@dummy-db.neon", ".tech/app"), "dbpass123"),
    ("http://" + ip(203, 0, 113, 77) + ":8080/status", ip(203, 0, 113, 77)),
    ("http://[" + IPV6 + "]:8080/health", "1c2a"),
    ("hxxp://api" + "[.]acmecorp[.]in/v1", "acmecorp"),
    ("ssh deploy@" + ip(198, 51, 100, 23), ip(198, 51, 100, 23)),
    ("reach ops@acmecorp" + ".in for access", "acmecorp"),
    (j("X-Api-Key: ", "8f3k2j9d0s8f7g6h5j"), "8f3k2j9d0s8f7g6h5j"),
]
DUMMY_PASS = [
    "see https://github.com/acme/repo",
    "run http://localhost:3000/api and http://127.0.0.1:8000",
    "docs at https://docs.python.org/3/",
    "needs version 1.2.3.4 of the lib",
]


class J_DummyUrls(Base):
    def test_dummy_urls_blocked_and_rewritten(self):
        for text, secret in DUMMY_BLOCK:
            with self.subTest(text=text):
                r = self.prompt(text)
                self.assertTrue(r and r.get("decision") == "block", "not blocked")
                clip = open(self.clip).read() if os.path.exists(self.clip) else ""
                self.assertNotIn(secret, clip)
                again = self.prompt(clip.strip())
                self.assertFalse(again and again.get("decision") == "block", "rewrite still blocked: %r" % clip)

    def test_dummy_public_urls_pass(self):
        for text in DUMMY_PASS:
            with self.subTest(text=text):
                self.assertFalse(self.blocked(text))


if __name__ == "__main__":
    unittest.main(verbosity=2)
