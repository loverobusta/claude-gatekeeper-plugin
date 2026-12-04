"""Run: python3 -m unittest discover -s tests -v"""
import json
import os
import subprocess
import sys
import tempfile
import re
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gkvault import read_vault  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VAULT = os.path.join(ROOT, "scripts", "vault.py")


def message_body(reason):
    """The block message minus the #guard-allow hint, which repeats the value for the user only."""
    return re.sub(r"Not secret\?.*?\(a domain also[^\n]*\n", "", reason, flags=re.S)


class GatekeeperTest(unittest.TestCase):
    def setUp(self):
        self.proj = tempfile.mkdtemp(prefix="gk-proj-")
        self.env = dict(os.environ, HOME=tempfile.mkdtemp(prefix="gk-home-"))
        for k in ("CLAUDE_PROJECT_DIR", "GATEKEEPER_TEST_CHOICE", "GATEKEEPER_KEY_FILE", "GATEKEEPER_KEY_SERVICE"):
            self.env.pop(k, None)
        self.env.update({"GATEKEEPER_TESTING": "1", "GATEKEEPER_NO_DIALOG": "1", "GATEKEEPER_NO_AUTOSEND": "1",
                         "GATEKEEPER_TICKET_DIR": tempfile.mkdtemp(prefix="gk-tickets-")})

    def run_vault(self, args, stdin=None, env=None):
        p = subprocess.run([sys.executable, VAULT] + args, input=stdin, capture_output=True, text=True,
                           cwd=self.proj, env=env or self.env)
        return p.returncode, p.stdout, p.stderr

    def hook(self, name, payload, env=None):
        payload.setdefault("cwd", self.proj)
        rc, out, err = self.run_vault([name], json.dumps(payload), env)
        self.assertEqual(rc, 0, err)
        return json.loads(out) if out.strip() else None

    # ---------------------------------------------------------------- guard
    def test_prompt_with_ip_is_blocked(self):
        r = self.hook("hook-prompt", {"prompt": "server ip - 78.23.42.3 is down, check nginx"})
        self.assertEqual(r["decision"], "block")
        self.assertIn("{{SERVER_IP}}", r["reason"])
        self.assertIn("server ip - {{SERVER_IP}} is down", r["reason"])
        self.assertEqual(read_vault(self.proj, self.env)["SERVER_IP"], "78.23.42.3")

    def test_manual_mode_and_off_mode(self):
        self.run_vault(["init"])
        self.run_vault(["mode", "manual"])
        r = self.hook("hook-prompt", {"prompt": "DB_PASSWORD=hunter22x please fix login"})
        self.assertEqual(r["decision"], "block")
        self.assertIn("{{DB_PASSWORD}}", r["reason"])
        self.run_vault(["mode", "off"])
        self.assertIsNone(self.hook("hook-prompt", {"prompt": "DB_PASSWORD=hunter22x please fix login"}))

    def test_placeholders_pass_with_context(self):
        self.hook("hook-prompt", {"prompt": "ip 78.23.42.3"})
        r = self.hook("hook-prompt", {"prompt": "ssh into {{SERVER_IP}} and check logs"})
        self.assertIn("additionalContext", r["hookSpecificOutput"])

    def test_tool_denials(self):
        self.hook("hook-prompt", {"prompt": "ip 78.23.42.3"})

        def dec(tool, ti):
            r = self.hook("hook-tool", {"tool_name": tool, "tool_input": ti})
            return None if r is None or "updatedInput" in r["hookSpecificOutput"] else r["hookSpecificOutput"]["permissionDecision"]
        self.assertEqual(dec("Read", {"file_path": os.path.join(self.proj, ".env")}), "deny")
        self.assertEqual(dec("Read", {"file_path": os.path.join(self.proj, ".gatekeeper/vault.json")}), "deny")
        self.assertIsNone(dec("Read", {"file_path": os.path.join(self.proj, ".env.example")}))
        self.assertEqual(dec("Bash", {"command": "cat .env"}), "deny")
        self.assertEqual(dec("Bash", {"command": "printenv"}), "deny")
        self.assertEqual(dec("Bash", {"command": "ssh root@78.23.42.3"}), "deny")
        self.assertEqual(dec("Bash", {"command": "python3 .gatekeeper/vault.py reveal x.md"}), "deny")
        self.assertIsNone(dec("Bash", {"command": 'python3 .gatekeeper/vault.py run -- "echo {{SERVER_IP}}"'}))
        self.assertIsNone(dec("Bash", {"command": "python3 .gatekeeper/vault.py status"}))
        self.assertIsNone(dec("Bash", {"command": "npm test"}))

    def test_run_masks_output(self):
        self.hook("hook-prompt", {"prompt": "ip 78.23.42.3"})
        rc, out, err = self.run_vault(["run", "--", "echo connecting to {{SERVER_IP}}; echo $SERVER_IP"])
        self.assertEqual(rc, 0, err)
        self.assertNotIn("78.23.42.3", out)
        self.assertEqual(out.count("{{SERVER_IP}}"), 2)

    def test_session_start_context(self):
        r = self.hook("hook-session", {"source": "startup"})
        ctx = r["hookSpecificOutput"]["additionalContext"]
        self.assertIn("Secrets guard is ON", ctx)
        self.assertIn("Work silently", ctx)
        self.assertNotIn("routing", ctx.lower())
        # opening a project creates nothing
        self.assertFalse(os.path.exists(os.path.join(self.proj, ".gatekeeper")))
        self.assertFalse(os.path.exists(os.path.join(self.proj, ".gitignore")))
        self.hook("hook-prompt", {"prompt": "ip 78.23.42.3"})
        ctx = self.hook("hook-session", {"source": "startup"})["hookSpecificOutput"]["additionalContext"]
        self.assertIn("{{SERVER_IP}}", ctx)
        self.assertNotIn("78.23.42.3", ctx)

    def test_session_never_sets_up_home_folder(self):
        env = dict(self.env)
        env["HOME"] = self.proj
        r = self.hook("hook-session", {"source": "startup"}, env=env)
        self.assertFalse(os.path.exists(os.path.join(self.proj, ".gatekeeper")))
        self.assertIn("init", r["hookSpecificOutput"]["additionalContext"])

    def test_session_refreshes_project_copy(self):
        self.run_vault(["init"])
        copy = os.path.join(self.proj, ".gatekeeper", "vault.py")
        with open(copy, "w") as f:
            f.write("# old version\n")
        self.hook("hook-session", {"source": "startup"})
        with open(copy) as f, open(VAULT) as g:
            self.assertEqual(f.read(), g.read())

    # ------------------------------------------------------- 1.3.0 coverage
    def test_gatekeeps_ips_rds_endpoints_domains(self):
        msg = ("prod 78.23.42.3, private 10.0.1.25, rds grazy.c9xyz.ap-south-1.rds.amazonaws.com, "
               "api https://api.grazy.in/v1/orders and site grazy.in")
        r = self.hook("hook-prompt", {"prompt": msg})
        self.assertEqual(r["decision"], "block")
        vals = set(read_vault(self.proj, self.env).values())
        for v in ("78.23.42.3", "10.0.1.25", "grazy.c9xyz.ap-south-1.rds.amazonaws.com", "api.grazy.in", "grazy.in"):
            self.assertIn(v, vals)
        self.assertIn("#guard-allow", r["reason"])

    def test_public_and_code_not_gatekept(self):
        self.assertIsNone(self.hook("hook-prompt", {"prompt": "see https://github.com/x and nextjs.org, edit "
                                                              "README.md and req.body on localhost:3000"}))

    def test_guard_allow_tag_and_unallow(self):
        r = self.hook("hook-prompt", {"prompt": "#guard-allow grazy.in 10.0.0.0/8"})
        self.assertEqual(r["decision"], "block")
        self.assertIn("let these through", r["reason"])
        self.assertIsNone(self.hook("hook-prompt", {"prompt": "call https://api.grazy.in/v1 from 10.0.1.25"}))
        self.hook("hook-prompt", {"prompt": "#guard-unallow grazy.in"})
        r = self.hook("hook-prompt", {"prompt": "call https://api.grazy.in/v1"})
        self.assertEqual(r["decision"], "block")

    def test_protect_category_off(self):
        self.hook("hook-prompt", {"prompt": "#guard-protect domains off"})
        self.assertIsNone(self.hook("hook-prompt", {"prompt": "our site is grazy.in"}))
        r = self.hook("hook-prompt", {"prompt": "server 78.23.42.3"})
        self.assertEqual(r["decision"], "block")
        rc, out, _ = self.run_vault(["protect"])
        self.assertIn("domains", out)

    def test_disable_enable_restores_mode(self):
        self.run_vault(["init"])
        self.run_vault(["mode", "manual"])
        self.run_vault(["disable"])
        self.assertIsNone(self.hook("hook-tool", {"tool_name": "Bash", "tool_input": {"command": "cat .env"}}))
        r = self.hook("hook-prompt", {"prompt": "server 78.23.42.3", "session_id": "s1"})
        self.assertNotIn("systemMessage", r)  # nothing shown to the user while disabled
        self.assertIn("disabled", r["hookSpecificOutput"]["additionalContext"])
        self.assertIsNone(self.hook("hook-prompt", {"prompt": "server 78.23.42.3", "session_id": "s1"}))
        rc, out, _ = self.run_vault(["enable"])
        r = self.hook("hook-prompt", {"prompt": "add a footer", "session_id": "s1"})
        self.assertIn("on again", r["hookSpecificOutput"]["additionalContext"])
        self.assertIsNone(self.hook("hook-prompt", {"prompt": "add a header", "session_id": "s1"}))
        self.assertIn("mode: manual", out)
        r = self.hook("hook-tool", {"tool_name": "Bash", "tool_input": {"command": "cat .env"}})
        self.assertEqual(r["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_disable_tag(self):
        r = self.hook("hook-prompt", {"prompt": "#guard-disable"})
        self.assertIn("OFF", r["reason"])
        r = self.hook("hook-prompt", {"prompt": "#guard-enable"})
        self.assertIn("ON", r["reason"])
    # ------------------------------------------------------- 1.4.0 reveal output
    def _transcript(self, reply):
        t = os.path.join(self.proj, "t.jsonl")
        with open(t, "w") as f:
            f.write(json.dumps({"type": "user", "message": {"role": "user", "content": "debug it"}}) + "\n")
            f.write(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [
                {"type": "tool_use", "name": "Bash", "input": {"command": "x"}}]}}) + "\n")
            f.write(json.dumps({"type": "user", "message": {"role": "user", "content": [
                {"type": "tool_result", "content": "ok"}]}}) + "\n")
            f.write(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [
                {"type": "text", "text": reply}]}}) + "\n")
        return t

    def test_stop_hook_reveals_commands(self):
        self.hook("hook-prompt", {"prompt": "api https://api.grazy.in/v1 on 78.23.42.3"})
        reply = ("Run this in your console:\n\n```bash\ncurl -s https://{{ENDPOINT}}/v1/health\n"
                 "ssh root@{{SERVER_IP}}\n```\nand tell me the output.")
        r = self.hook("hook-stop", {"transcript_path": self._transcript(reply)})
        self.assertIsNone(r)  # clipboard copy is off by default: nothing to announce
        with open(os.path.join(self.proj, ".gatekeeper", "last-reply.revealed.md")) as f:
            full = f.read()
        self.assertIn("curl -s https://api.grazy.in/v1/health", full)
        self.assertIn("ssh root@78.23.42.3", full)
        # Claude can't read it or print it
        r = self.hook("hook-tool", {"tool_name": "Read", "tool_input": {
            "file_path": os.path.join(self.proj, ".gatekeeper", "last-reply.revealed.md")}})
        self.assertEqual(r["hookSpecificOutput"]["permissionDecision"], "deny")
        r = self.hook("hook-tool", {"tool_name": "Bash", "tool_input": {"command": "python3 .gatekeeper/vault.py last"}})
        self.assertEqual(r["hookSpecificOutput"]["permissionDecision"], "deny")
        rc, out, _ = self.run_vault(["last"])
        self.assertIn("https://api.grazy.in/v1/health", out)

    def test_stop_hook_quiet_without_placeholders(self):
        self.hook("hook-prompt", {"prompt": "ip 78.23.42.3"})
        self.assertIsNone(self.hook("hook-stop", {"transcript_path": self._transcript("All tests pass.")}))
        self.run_vault(["autoreveal", "off"])
        self.assertIsNone(self.hook("hook-stop", {"transcript_path": self._transcript("`ssh {{SERVER_IP}}`")}))

    def test_guard_reveal_tag(self):
        self.hook("hook-prompt", {"prompt": "ip 78.23.42.3"})
        t = self._transcript("Try `ping {{SERVER_IP}}` from your laptop.")
        r = self.hook("hook-prompt", {"prompt": "#guard-reveal", "transcript_path": t})
        self.assertEqual(r["decision"], "block")
        self.assertIn("ping 78.23.42.3", r["reason"])
        self.assertIn("NOT sent to Claude", r["reason"])
    # ------------------------------------------------------- 1.4.1 auto-send in the Claude desktop app
    def test_autosend_script_handles_desktop_app(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("vault", VAULT)
        v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v)
        script = v._autosend_script(["Claude", "Terminal"])
        self.assertIn('set guiApps to {"Claude"}', script)
        self.assertIn('keystroke "a" using command down', script)   # desktop app: select all
        self.assertIn('keystroke "u" using control down', script)   # terminals: clear line
        self.assertIn('keystroke "v" using command down', script)
        self.assertIn("key code 36", script)

    def test_block_message_explains_last_autosend_failure(self):
        self.run_vault(["init"])
        log = os.path.join(self.proj, ".gatekeeper", "guard.log")
        with open(log, "w") as f:
            f.write(json.dumps({"event": "autosend_failed",
                                "reason": "macOS hasn't allowed Claude to send keystrokes."}) + "\n")
        import importlib.util
        spec = importlib.util.spec_from_file_location("vault", VAULT)
        v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v)
        self.assertIn("allowed Claude", v.last_autosend_problem(self.proj))
        self.assertIn("doctor", v._autosend_note(self.proj))
        with open(log, "a") as f:
            f.write(json.dumps({"event": "autosend_sent", "app": "Claude"}) + "\n")
        self.assertIsNone(v.last_autosend_problem(self.proj))
    # ------------------------------------------------------- 1.4.2 no infra hosts under public domains
    def test_infra_hosts_under_public_domains_are_caught(self):
        msg = ("Host: db-prod-01.internal.example.net\nHost2: redis-cache.prod.example.net\n"
               "see api.example.net and https://docs.github.com/en and db.internal.github.io")
        r = self.hook("hook-prompt", {"prompt": msg})
        vals = set(read_vault(self.proj, self.env).values())
        for v in ("db-prod-01.internal.example.net", "redis-cache.prod.example.net", "api.example.net",
                  "db.internal.github.io"):
            self.assertIn(v, vals)
        self.assertNotIn("docs.github.com", vals)
        self.assertEqual(r["decision"], "block")
    # ------------------------------------------------------- 1.5.0 real values on screen (MessageDisplay)
    def test_display_hook_shows_real_values(self):
        self.hook("hook-prompt", {"prompt": "api https://api.grazy.in/v1 on 78.23.42.3"})
        r = self.hook("hook-display", {"delta": "Run:\n```\ncurl https://{{ENDPOINT}}/v1/health\nssh root@{{SERVER_IP}}\n```\n"})
        shown = r["hookSpecificOutput"]["displayContent"]
        self.assertEqual(r["hookSpecificOutput"]["hookEventName"], "MessageDisplay")
        self.assertIn("curl https://api.grazy.in/v1/health", shown)
        self.assertIn("ssh root@78.23.42.3", shown)
        self.assertIsNone(self.hook("hook-display", {"delta": "All tests pass.\n"}))
        self.assertIsNone(self.hook("hook-display", {"delta": "unknown {{NOT_STORED}}\n"}))
        self.run_vault(["showreal", "off"])
        self.assertIsNone(self.hook("hook-display", {"delta": "ssh root@{{SERVER_IP}}\n"}))
        self.run_vault(["showreal", "on"])
        self.run_vault(["disable"])
        self.assertIsNone(self.hook("hook-display", {"delta": "ssh root@{{SERVER_IP}}\n"}))

    def test_asking_for_a_value_does_not_expose_it(self):
        self.hook("hook-prompt", {"prompt": "db is delta.cxsefv.rds.amazonaws.com"})
        shown = {"delta": "Host: {{RDS_ENDPOINT}}\n"}
        self.assertIn("delta.cxsefv", self.hook("hook-display", dict(shown))["hookSpecificOutput"]["displayContent"])
        r = self.hook("hook-prompt", {"prompt": "what is the db host?"})
        ctx = r["hookSpecificOutput"]["additionalContext"]
        self.assertIn("Do NOT look it up", ctx)
        self.assertNotIn("cxsefv", json.dumps(r))
        self.assertIsNone(self.hook("hook-display", dict(shown)))  # screen shows the placeholder this turn
        self.hook("hook-stop", {"last_assistant_message": "Host: {{RDS_ENDPOINT}}"})
        self.assertIn("delta.cxsefv", self.hook("hook-display", dict(shown))["hookSpecificOutput"]["displayContent"])
        self.assertIsNone(self.hook("hook-prompt", {"prompt": "fix the failing login test"}))

    def test_labelled_hosts_under_public_domains_are_caught(self):
        for text in ("my db is freshy.aojsdjbsdchsdc.eu-west-1.amazon.com add it to the env",
                     "server is app.internalx.amazon.com",
                     "visit https://freshy.abc.eu-west-1.amazon.com/health"):
            r = self.hook("hook-prompt", {"prompt": text})
            self.assertEqual(r["decision"], "block", text)
        for text in ("see https://docs.aws.amazon.com/rds/latest/ug", "db is www.mongodb.com docs",
                     "open console.aws.amazon.com"):
            self.assertIsNone(self.hook("hook-prompt", {"prompt": text}), text)

    def test_envset_writes_env_without_showing_values(self):
        self.hook("hook-prompt", {"prompt": "my db is freshy.aojsdjbsdchsdc.eu-west-1.amazon.com"})
        with open(os.path.join(self.proj, ".env"), "w") as f:
            f.write("PORT=5000\nMONGODB_URI=mongodb://localhost:27017/app\n")
        rc, out, err = self.run_vault(["envset", "MONGODB_URI", "mongodb://{{DB_HOST}}:27017/app"])
        self.assertEqual(rc, 0, err)
        self.assertNotIn("freshy", out)
        with open(os.path.join(self.proj, ".env")) as f:
            self.assertEqual(f.read(), "PORT=5000\nMONGODB_URI=mongodb://freshy.aojsdjbsdchsdc.eu-west-1.amazon.com:27017/app\n")
        self.assertEqual(self.run_vault(["envset", "X", "{{NOPE}}"])[0], 2)
        self.assertEqual(self.run_vault(["envset", "X", "y", "../.env"])[0], 2)
        cmd = "python3 .gatekeeper/vault.py envset MONGODB_URI 'mongodb://{{DB_HOST}}:27017/app'"
        r = self.hook("hook-tool", {"tool_name": "Bash", "tool_input": {"command": cmd}})
        self.assertIn("GK_TICKET=", r["hookSpecificOutput"]["updatedInput"]["command"])  # allowed, with a ticket
        r = self.hook("hook-tool", {"tool_name": "Bash", "tool_input": {"command": "cat .env"}})
        self.assertEqual(r["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_common_dev_text_is_not_flagged_but_ipv6_is(self):
        for text in ("run it on localhost:3000 and 127.0.0.1", "mail admin@gmail.com", "needs version 1.2.3.4 of the lib",
                     "at 12:30:45 today", "std::vector<int> and fe80::1"):
            self.assertIsNone(self.hook("hook-prompt", {"prompt": text}), text)
        r = self.hook("hook-prompt", {"prompt": "vm ip: 2401:4900:1c2a::5"})
        self.assertEqual(r["decision"], "block")
        self.assertNotIn("2401:4900", message_body(r["reason"]))

    def test_org_rules_file(self):
        rules = os.path.join(self.proj, "gatekeeper.rules")
        with open(rules, "w") as f:
            f.write("# org rules\ndomain: acmecorp.in\nrds: *.rds.amazonaws.com\nredis: *.cache.amazonaws.com\n"
                    "alb: *.elb.amazonaws.com   # load balancers\nip: 203.0.113.0/24\naws_account: 123456789012\n"
                    "name: acme-prod-*\ntext: Project-Falcon\nregex: \\bFAL-(\\d{6})\\b\n")
        rc, out, _ = self.run_vault(["rules", "check"])
        self.assertEqual(rc, 0, out)
        text = ("api.acmecorp.in; redis acme-c.x1.0001.aps1.cache.amazonaws.com; lb acme-alb-1.ap-south-1.elb.amazonaws.com; "
                "ip 203.0.113.77; acct 123456789012; arn:aws:iam::999988887777:role/dev; acme-prod-bucket; "
                "Project-Falcon; ticket FAL-123456")
        r = self.hook("hook-prompt", {"prompt": text})
        self.assertEqual(r["decision"], "block")
        shown = message_body(r["reason"])
        for leaked in ("acmecorp.in", "acme-c.x1", "acme-alb", "203.0.113.77", "123456789012", "999988887777",
                       "acme-prod-bucket", "Project-Falcon", "123456"):
            self.assertNotIn(leaked, shown, leaked)
        for name in ("INTERNAL_DOMAIN", "REDIS_HOST", "ALB_HOST", "AWS_ACCOUNT_ID", "INTERNAL_NAME", "SECRET_TEXT"):
            self.assertIn("{{%s" % name, shown)
        # Claude can neither read nor change the rules, and can't list them.
        for tool, ti in (("Read", {"file_path": rules}), ("Bash", {"command": "cat gatekeeper.rules"}),
                         ("Bash", {"command": "python3 .gatekeeper/vault.py rules"}),
                         ("Edit", {"file_path": os.path.join(self.proj, ".gatekeeper", "guard-rules.txt")})):
            r = self.hook("hook-tool", {"tool_name": tool, "tool_input": ti})
            self.assertEqual(r["hookSpecificOutput"]["permissionDecision"], "deny", (tool, ti))
        # allow list still wins, and ordinary text is untouched
        self.hook("hook-prompt", {"prompt": "#guard-allow acmecorp.in"})
        self.assertIsNone(self.hook("hook-prompt", {"prompt": "mail support@acmecorp.in about github.com"}))

    def test_rules_bad_lines_are_reported(self):
        with open(os.path.join(self.proj, "gatekeeper.rules"), "w") as f:
            f.write("bogus: x\nip: not-an-ip\naws_account: 12\nregex: (\n")
        rc, out, _ = self.run_vault(["rules", "check"])
        self.assertEqual(rc, 1)
        self.assertEqual(out.count("problem:"), 4)

    def test_aws_account_ids_builtin(self):
        for text in ("role arn:aws:iam::123456789012:role/x", "my account id is 123456789012",
                     "123456789012.dkr.ecr.ap-south-1.amazonaws.com/app"):
            self.assertEqual(self.hook("hook-prompt", {"prompt": text})["decision"], "block", text)
        self.assertIsNone(self.hook("hook-prompt", {"prompt": "order number 555566667777 shipped"}))


    def test_release_constant_matches_manifest(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("gk", VAULT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with open(os.path.join(os.path.dirname(VAULT), "..", ".claude-plugin", "plugin.json")) as f:
            self.assertEqual(mod.RELEASE, json.load(f)["version"])


if __name__ == "__main__":
    unittest.main()
