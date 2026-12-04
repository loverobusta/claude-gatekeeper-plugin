"""Tests for 2.6.0: master key, encrypted vault, hash checking, tickets, sandbox-safe helper."""
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VAULT = os.path.join(REPO, "scripts", "vault.py")


def load_module():
    spec = importlib.util.spec_from_file_location("gk26", VAULT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Base(unittest.TestCase):
    def setUp(self):
        self.proj = tempfile.mkdtemp(prefix="gk26-")
        self.home = tempfile.mkdtemp(prefix="gk26-home-")
        self.keyfile = os.path.join(self.home, "test-keys", "master.key")
        base = dict(os.environ, HOME=self.home, GATEKEEPER_NO_DIALOG="1", GATEKEEPER_NO_AUTOSEND="1")
        for k in ("CLAUDE_PROJECT_DIR", "GATEKEEPER_TEST_CHOICE", "GATEKEEPER_TESTING", "GATEKEEPER_KEY_FILE",
                  "GATEKEEPER_KEY_SERVICE"):
            base.pop(k, None)
        self.user_env = dict(base, GATEKEEPER_TESTING="1", GATEKEEPER_KEY_FILE=self.keyfile)
        self.agent_env = base
        self._saved_env = dict(os.environ)
        os.environ.clear()
        os.environ.update(self.user_env)
        self.cli(["init"])

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._saved_env)

    def cli(self, args, stdin=None, env=None):
        p = subprocess.run([sys.executable, VAULT] + args, input=stdin, capture_output=True, text=True,
                           cwd=self.proj, env=env or self.user_env, timeout=60)
        return p.returncode, p.stdout, p.stderr

    def hook(self, name, payload, env=None):
        payload = dict(payload, cwd=self.proj)
        rc, out, err = self.cli([name], json.dumps(payload), env=env)
        self.assertEqual(rc, 0, err)
        return json.loads(out) if out.strip() else None

    def tool(self, name, ti):
        r = self.hook("hook-tool", {"tool_name": name, "tool_input": ti})
        return r and r.get("hookSpecificOutput", {}).get("permissionDecision")


class MasterKey(Base):
    def test_created_private_and_reused(self):
        gk = load_module()
        self.assertIsNone(gk.master_key())
        k = gk.master_key(create=True)
        self.assertEqual(len(k), 32)
        self.assertEqual(stat.S_IMODE(os.stat(self.keyfile).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.keyfile)).st_mode), 0o700)
        self.assertEqual(gk.master_key(create=True), k)
        self.assertEqual(gk.master_key(), k)

    def test_damaged_key_is_never_replaced(self):
        gk = load_module()
        os.makedirs(os.path.dirname(self.keyfile))
        with open(self.keyfile, "w") as f:
            f.write("not a key\n")
        with self.assertRaises(gk.KeyError_):
            gk.master_key(create=True)
        self.assertEqual(open(self.keyfile).read(), "not a key\n")

    def test_test_key_file_needs_testing_flag(self):
        os.environ.pop("GATEKEEPER_TESTING")
        gk = load_module()
        self.assertNotEqual(gk.key_file(), self.keyfile)
        self.assertTrue(gk.key_file().startswith(os.path.join(self.home, ".gatekeeper", "keys")))

    def test_dev_build_uses_its_own_key(self):
        gk = load_module()
        os.environ.pop("GATEKEEPER_TESTING")
        gk.RELEASE = "2.6.0-dev"
        self.assertTrue(gk.key_file().endswith("/gatekeeper-dev.key"))
        gk.RELEASE = "2.6.0"
        self.assertTrue(gk.key_file().endswith("/gatekeeper.key"))
        os.environ["GATEKEEPER_KEY_SERVICE"] = "../evil"
        self.assertTrue(gk.key_file().endswith("/gatekeeper.key"))

    def test_derived_keys_differ_by_purpose_and_vault(self):
        gk = load_module()
        m = gk.master_key(create=True)
        a, b, c = gk.derive_key(m, "enc", "s1"), gk.derive_key(m, "hash", "s1"), gk.derive_key(m, "enc", "s2")
        self.assertEqual(len({a, b, c}), 3)
        self.assertEqual(a, gk.derive_key(m, "enc", "s1"))

    def test_doctor_reports_key(self):
        rc, out, _ = self.cli(["doctor"])
        self.assertIn("master key       : not made yet", out)
        load_module().master_key(create=True)
        os.chmod(self.keyfile, 0o644)
        rc, out, _ = self.cli(["doctor"])
        self.assertIn("readable by other users", out)
        os.chmod(self.keyfile, 0o600)
        rc, out, _ = self.cli(["doctor"])
        self.assertIn("master key       : ok", out)
        self.assertIn("openssl", out)

    def test_claude_cannot_reach_key(self):
        kf = "~/.gatekeeper/keys/gatekeeper.key"
        self.assertEqual(self.tool("Read", {"file_path": os.path.join(self.home, ".gatekeeper", "keys",
                                                                      "gatekeeper.key")}), "deny")
        for cmd in ("cat %s" % kf, "cp $HOME/.gatekeeper/keys/gatekeeper-dev.key /tmp/k",
                    "GATEKEEPER_KEY_FILE=/tmp/k python3 .gatekeeper/vault.py run -- 'echo {{X}}'",
                    "GATEKEEPER_KEY_SERVICE=x python3 .gatekeeper/vault.py status"):
            self.assertEqual(self.tool("Bash", {"command": cmd}), "deny", cmd)
        self.assertEqual(self.tool("Write", {"file_path": os.path.join(self.proj, "x.sh"),
                                             "content": "export GATEKEEPER_KEY_FILE=/tmp/k\n"}), "deny")


if __name__ == "__main__":
    unittest.main()
