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
        self.user_env = dict(base, GATEKEEPER_TESTING="1")   # stands in for the user's own terminal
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

    def tool(self, name, ti):
        r = self.hook("hook-tool", {"tool_name": name, "tool_input": ti})
        return r and r["hookSpecificOutput"]["permissionDecision"]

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
        self.assertEqual(self.cli(["disable"], env=self.agent_env)[0], 4)
        self.hook("hook-prompt", {"prompt": "/gatekeeper:disable"})
        self.assertEqual(self.cli(["disable"], env=self.agent_env)[0], 0)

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


    def test_scan_reports_credentials_not_hosts(self):
        pw = "Sup3r" + "S3cret!x9"
        key = "sk_live_" + "51HxQabcdefghijklmnopqrstu"
        self._write("src/db.ts", 'const DB_PASSWORD = "%s";\nconst host = "%s";\nconst ip = "%s";\n'
                                 'const k = "%s";\nconst site = "https://api.mycompany.in/v1";\n'
                                 'const u = process.env.DB_HOST;\n'
                    % (pw, "prod-db.c9xk2.ap-south-1.rds." + "amazonaws.com", ip(78, 23, 42, 3), key))
        self._write("docker-compose.yml", "REDIS_HOST: cache.mycompany.in\nDOMAIN=acmecorp.in\n")
        self._write("node_modules/x/i.js", 'const DB_PASSWORD = "%s";\n' % pw)
        self._write(".env", "A=" + pw + "\n")
        rc, out, _ = self.cli(["scan", "."], env=self.agent_env)  # Claude may run it
        self.assertEqual(rc, 1)
        self.assertIn("src/db.ts: DB_PASSWORD x1, STRIPE_KEY x1", out)
        for absent in ("docker-compose", "node_modules", ".env", "RDS", "SERVER_IP", "DOMAIN", "ENDPOINT", pw, key):
            self.assertNotIn(absent, out.split("\n\n")[0], absent)
        rc, out, _ = self.cli(["scan", "docker-compose.yml"])
        self.assertEqual(rc, 0)
        self.assertIn("No credentials", out)

    def test_mask_and_statusline_are_gone(self):
        self.assertEqual(self.cli(["mask", "."])[0], 2)
        self.assertEqual(self.cli(["statusline"])[0], 2)
        self.assertFalse(os.path.exists(os.path.join(REPO, "skills", "mask")))
        os.makedirs(os.path.join(self.proj, ".gatekeeper", "backups", "src"))
        bak = os.path.join(self.proj, ".gatekeeper", "backups", "src", "db.ts.1")
        self.assertEqual(self.tool("Read", {"file_path": bak}), "deny")  # left by older versions


    def test_scan_ignores_references_placeholders_and_code(self):
        quiet = [
            'const DB_PASSWORD = process.env.DB_PASSWORD;', 'password = os.getenv("DB_PASSWORD")',
            "api_key = env('API_KEY')", 'DB_PASSWORD: ${DB_PASSWORD}', '- DB_PASSWORD=${DB_PASSWORD:-}',
            'DB_PASSWORD: ${{ secrets.DB_PASSWORD }}', "password: config.get('db.password')",
            'const password = req.body.password;', 'if (password === undefined) throw new Error("password missing")',
            'DB_PASSWORD=', '"password": ""', 'DB_PASSWORD=your-password-here', 'DB_PASSWORD=changeme',
            "password: '<your-password>'", 'API_KEY=xxxxxxxxxxxx', 'SECRET_KEY=REPLACE_ME', 'password: string;',
            'password: z.string().min(8),', 'password: await bcrypt.hash(password, 10),',
            'const token = jwt.sign(payload, process.env.JWT_SECRET)', 'DB_PASSWORD=$DB_PASSWORD',
            'password = get_secret("db/password")', 'DATABASE_URL=postgres://user:<password>@localhost:5432/app',
            'mongodb://admin:${MONGO_PASSWORD}@mongo:27017', "password: <%= ENV['DB_PASSWORD'] %>",
            'String pw = System.getenv("DB_PASSWORD");']
        real = {
            "DB_PASSWORD": 'const DB_PASSWORD = "%s";' % ("Sup3r" + "S3cret!x9"),
            "DB_PASSWORD ": "DB_PASSWORD=" + "Fake123" + "Pass",
            "DATABASE_URL": 'const url = "postgres://admin:%s@db.internal.net:5432/app";' % ("Hunter" + "22xyz"),
            "STRIPE_KEY": 'const key = "%s";' % ("sk_live_" + "51HxQabcdefghijklmnopqrstu"),
            "JWT_SECRET": 'JWT_SECRET: "%s"' % ("a8f5f167f44f" + "4964e6c998dee827110c"),
            "PASSWORD": 'password = "%s"' % ("CorrectHorse" + "BatteryStaple")}
        self._write("src/quiet.ts", "\n".join(quiet) + "\n")
        rc, out, _ = self.cli(["scan", "src/quiet.ts"])
        self.assertEqual((rc, out.strip()), (0, "No credentials found in src/quiet.ts."))
        for name, line in real.items():
            self._write("src/real.ts", line + "\n")
            rc, out, _ = self.cli(["scan", "src/real.ts"])
            self.assertEqual(rc, 1, line)
            self.assertIn(name.strip(), out)


if __name__ == "__main__":
    unittest.main()
