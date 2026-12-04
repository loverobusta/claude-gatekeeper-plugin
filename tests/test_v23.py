"""Tests for behaviour added in 2.3.0 (beyond the v2 audit's own checks)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VAULT = os.path.join(REPO, "scripts", "vault.py")


def ip(*o):
    return ".".join(map(str, o))


class V23(unittest.TestCase):
    def setUp(self):
        self.proj = tempfile.mkdtemp(prefix="gk23-")
        self.home = tempfile.mkdtemp(prefix="gk23-home-")
        base = dict(os.environ, HOME=self.home, GATEKEEPER_NO_DIALOG="1", GATEKEEPER_NO_AUTOSEND="1")
        for k in ("CLAUDE_PROJECT_DIR", "GATEKEEPER_TEST_CHOICE", "GATEKEEPER_TESTING"):
            base.pop(k, None)
        self.tickets = tempfile.mkdtemp(prefix="gk23-tickets-")
        self.user_env = dict(base, GATEKEEPER_TESTING="1",   # stands in for the user's own terminal
                             GATEKEEPER_TICKET_DIR=self.tickets)
        self.agent_env = base                                 # no terminal: how Claude's Bash tool runs
        self.cli(["init"])

    def cli(self, args, stdin=None, env=None):
        p = subprocess.run([sys.executable, VAULT] + args, input=stdin, capture_output=True, text=True,
                           cwd=self.proj, env=env or self.user_env, timeout=60)
        return p.returncode, p.stdout, p.stderr

    def hook(self, name, payload):
        payload = dict(payload, cwd=self.proj)
        rc, out, err = self.cli([name], json.dumps(payload))
        self.assertEqual(rc, 0, err)
        return json.loads(out) if out.strip() else None

    def as_claude(self, cmd):
        """What happens when Claude runs CMD with its Bash tool: PreToolUse hook, the (rewritten) command, then
        the PostToolUse hook. Returns ("deny", reason) or (exit code, output)."""
        r = self.hook("hook-tool", {"tool_name": "Bash", "tool_input": {"command": cmd}})
        hso = (r or {}).get("hookSpecificOutput", {})
        if hso.get("permissionDecision") == "deny":
            return "deny", hso.get("permissionDecisionReason")
        run = hso.get("updatedInput", {}).get("command", cmd)
        p = subprocess.run(["bash", "-c", run], cwd=self.proj, env=self.user_env, capture_output=True, text=True,
                           timeout=60)
        self.hook("hook-post", {"tool_name": "Bash", "tool_input": {"command": run}})
        return p.returncode, p.stdout + p.stderr

    def tool(self, name, ti):
        r = self.hook("hook-tool", {"tool_name": name, "tool_input": ti})
        return None if not r or "updatedInput" in r["hookSpecificOutput"] else r["hookSpecificOutput"]["permissionDecision"]

    def test_user_only_commands_refuse_without_a_terminal(self):
        for args in (["mode", "off"], ["allow", "acme.in"], ["protect", "ips", "off"], ["last"], ["rules"],
                     ["remove", "X"], ["showreal", "off"], ["harden"]):
            rc, _, err = self.cli(args, env=self.agent_env)
            self.assertEqual(rc, 4, args)
            self.assertIn("own terminal", err)
        rc, out, _ = self.cli(["mode"], env=self.user_env)
        self.assertIn("ask", out)

    def test_copied_script_cannot_change_settings(self):
        copy = os.path.join(tempfile.mkdtemp(), "gk-copy.py")
        shutil.copy(VAULT, copy)
        p = subprocess.run([sys.executable, copy, "mode", "off"], cwd=self.proj, env=self.agent_env,
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 4)
        cfg = json.load(open(os.path.join(self.proj, ".gatekeeper", "config.json")))
        self.assertNotEqual(cfg.get("mode"), "off")

    def test_disable_runs_only_after_users_slash_command(self):
        self.assertNotEqual(self.cli(["disable"], env=self.agent_env)[0], 0)  # no terminal, no ticket
        self.assertEqual(self.as_claude("python3 .gatekeeper/vault.py disable")[0], "deny")
        self.hook("hook-prompt", {"prompt": "/gatekeeper:disable"})
        self.assertEqual(self.as_claude("python3 .gatekeeper/vault.py disable")[0], 0)
        self.assertEqual(self.cli(["mode"])[1].split(": ")[-1].strip(), "off")

    def test_hooks_fail_closed_on_unexpected_errors(self):
        with open(os.path.join(self.proj, ".gatekeeper", "guard-allow.txt"), "wb") as f:
            f.write(b"\xff\xfe\x00bad")  # undecodable: loading it raises inside the hook
        r = self.hook("hook-prompt", {"prompt": "server " + ip(78, 23, 42, 3)})
        self.assertEqual(r["decision"], "block")
        self.assertEqual(self.tool("Bash", {"command": "ls"}), "deny")

    def test_weak_values_still_masked_in_run_output(self):
        self.cli(["set", "DB_USER"], stdin="admin")
        rc, out, _ = self.cli(["run", "--", "echo user={{DB_USER}}"])
        self.assertIn("user={{DB_USER}}", out)
        self.assertIsNone(self.hook("hook-prompt", {"prompt": "fix the admin page"}))

    def test_run_masks_reversed_and_encoded_composites(self):
        self.cli(["set", "PW"], stdin="hunter" + "22x")
        out = self.cli(["run", "--", "printf %s {{PW}} | rev; printf 'u:%s' {{PW}} | xxd -p"])[1]
        self.assertNotIn("x22retnuh", out)
        self.assertNotIn("hunter22x".encode().hex(), out)

    def test_other_tools_are_checked(self):
        self.cli(["set", "PW"], stdin="hunter" + "22x")
        with open(os.path.join(self.proj, ".env"), "w") as f:
            f.write("A=1\n")
        self.assertEqual(self.tool("WebFetch", {"url": "https://x.test/?q=hunter22x", "prompt": "p"}), "deny")
        self.assertEqual(self.tool("mcp__fs__read_file", {"path": ".env"}), "deny")
        self.assertIsNone(self.tool("WebFetch", {"url": "https://docs.python.org/3/", "prompt": "read"}))
        self.assertIsNone(self.tool("TodoWrite", {"todos": [{"content": "update .env docs", "status": "pending"}]}))

    def test_harden_writes_claude_code_rules(self):
        with open(os.path.join(self.proj, ".env"), "w") as f:
            f.write("A=1\n")
        rc, out, err = self.cli(["harden", "--sandbox"])
        self.assertEqual(rc, 0, err)
        cfg = json.load(open(os.path.join(self.proj, ".claude", "settings.json")))
        self.assertIn("Read(/.env)", cfg["permissions"]["deny"])
        self.assertIn("Edit(/.gatekeeper/**)", cfg["permissions"]["deny"])
        self.assertTrue(cfg["sandbox"]["enabled"])
        self.assertIn("./.env", cfg["sandbox"]["filesystem"]["denyRead"])
        self.assertEqual(self.cli(["harden"])[0], 0)  # idempotent
        cfg2 = json.load(open(os.path.join(self.proj, ".claude", "settings.json")))
        self.assertEqual(len(cfg2["permissions"]["deny"]), len(cfg["permissions"]["deny"]))

    def test_s3_buckets_caught(self):
        r = self.hook("hook-prompt", {"prompt": "backups go to s3://company-prod-backups/db"})
        self.assertEqual(r["decision"], "block")
        self.assertIsNone(self.hook("hook-prompt", {"prompt": "aws s3 ls s3://my-bucket/"}))

    def test_testing_switch_is_off_limits_to_claude(self):
        self.assertEqual(self.tool("Bash", {"command": "GATEKEEPER_TESTING=1 python3 x.py mode off"}), "deny")
        self.assertEqual(self.tool("Write", {"file_path": "t.sh", "content": "export GATEKEEPER_TESTING=1"}), "deny")
        self.assertEqual(self.tool("Write", {"file_path": "t.py", "content": "open('.gatekeeper/config.json','w')"}), "deny")

    def test_git_add_all_checks_ignore_rules(self):
        subprocess.run(["git", "init", "-q"], cwd=self.proj)
        with open(os.path.join(self.proj, "prod.env"), "w") as f:
            f.write("A=1\n")
        self.assertEqual(self.tool("Bash", {"command": "git add -A"}), "deny")
        with open(os.path.join(self.proj, ".gitignore"), "a") as f:
            f.write("*.env\n.gatekeeper/vault.json\n")
        self.assertIsNone(self.tool("Bash", {"command": "git add -A"}))


    def test_statusline_install_show_and_remove(self):
        claude = os.path.join(self.home, ".claude")
        os.makedirs(claude, exist_ok=True)
        settings = os.path.join(claude, "settings.json")
        with open(settings, "w") as f:
            json.dump({"statusLine": {"type": "command", "command": "echo mine"}, "theme": "dark"}, f)
        self.assertEqual(self.cli(["statusline", "install"], env=self.agent_env)[0], 4)
        self.assertEqual(self.cli(["statusline", "install"])[0], 0)
        cfg = json.load(open(settings))
        self.assertIn("gatekeeper-statusline.py", cfg["statusLine"]["command"])
        self.assertEqual(cfg["theme"], "dark")
        script = os.path.join(claude, "gatekeeper-statusline.py")

        def line():
            p = subprocess.run([sys.executable, script], input=json.dumps({"cwd": self.proj}), capture_output=True,
                               text=True, env=self.user_env)
            return p.stdout
        self.cli(["set", "PW"], stdin="hunter" + "22x")
        out = line()
        self.assertIn("mine", out)
        self.assertIn("Gatekeeper ON", out)
        self.assertIn("1 secret", out)
        self.assertNotIn("hunter", out)
        self.cli(["disable"])
        self.assertIn("Gatekeeper OFF", line())
        self.assertIn("Gatekeeper OFF", self.cli(["statusline"])[1])
        self.assertEqual(self.cli(["statusline", "remove"])[0], 0)
        self.assertEqual(json.load(open(settings))["statusLine"]["command"], "echo mine")
        self.assertFalse(os.path.exists(script))


    def test_existence_checks_on_gatekeeper_folder_allowed(self):
        ok = "if [ -f .gatekeeper/vault.py ]; then python3 .gatekeeper/vault.py status; else ls -d .gatekeeper; fi"
        self.assertIsNone(self.tool("Bash", {"command": ok}))
        for bad in ("if true; then cat .gatekeeper/vault.json; fi", "{ cat .gatekeeper/config.json; }",
                    "ls .gatekeeper; cat .gatekeeper/vault.json"):
            self.assertEqual(self.tool("Bash", {"command": bad}), "deny", bad)


    def _write(self, rel, text):
        fp = os.path.join(self.proj, rel)
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        with open(fp, "w") as f:
            f.write(text)
        return fp

    def test_mask_moves_hardcoded_credentials_into_the_vault(self):
        pw = "Sup3r" + "S3cret!x9"
        host = "prod-db.c9xk2.ap-south-1.rds." + "amazonaws.com"
        src = self._write("src/db.ts", 'const DB_PASSWORD = "%s";\nconst c = new Client({ host: "%s" });\n'
                                       'const u = process.env.DB_HOST;\n' % (pw, host))
        self._write("node_modules/x/i.js", 'k = "%s"\n' % ip(78, 23, 42, 3))
        env = self._write(".env", "A=" + pw + "\n")
        rc, out, _ = self.cli(["scan", "."])
        self.assertEqual(rc, 1)
        self.assertIn("src/db.ts", out)
        self.assertNotIn("node_modules", out)
        self.assertNotIn(pw, out)
        rc, out, _ = self.cli(["mask", "--dry-run", "."])
        self.assertIn("{{DB_PASSWORD}}", out)
        self.assertNotIn(pw, out)
        self.assertIn(pw, open(src).read())  # dry run changes nothing
        rc, out = self.as_claude("python3 .gatekeeper/vault.py mask --skip RDS_ENDPOINT .")  # Claude may run it
        self.assertEqual(rc, 0, out)
        self.assertNotIn(pw, out)
        text = open(src).read()
        self.assertNotIn(pw, text)
        self.assertIn('"{{DB_PASSWORD}}"', text)
        self.assertIn(host, text)  # skipped
        self.assertIn("process.env.DB_HOST", text)
        self.assertEqual(open(env).read(), "A=" + pw + "\n")  # .env never masked
        rc, out, _ = self.cli(["list"])
        self.assertIn("DB_PASSWORD", out)
        # the backup is hidden from Claude, and only the user can undo
        self.assertEqual(self.tool("Bash", {"command": "cat .gatekeeper/backups/src/*"}), "deny")
        self.assertEqual(self.cli(["unmask", "src/db.ts"], env=self.agent_env)[0], 4)
        self.assertEqual(self.cli(["unmask", "src/db.ts"])[0], 0)
        self.assertIn(pw, open(src).read())
        self.assertEqual(self.cli(["mask", ".env"])[0], 2)
        self.assertEqual(self.tool("Bash", {"command": "python3 .gatekeeper/vault.py mask --dry-run ."}), None)
        self.assertEqual(self.tool("Bash", {"command": "python3 .gatekeeper/vault.py unmask src/db.ts"}), "deny")


if __name__ == "__main__":
    unittest.main()
