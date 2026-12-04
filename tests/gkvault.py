"""Test helper: read a project's vault the way Gatekeeper does (decrypting vault.enc.json)."""
import json
import os
import subprocess
import sys

VAULT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "vault.py")

_CODE = r"""
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("gk", sys.argv[1])
gk = importlib.util.module_from_spec(spec); spec.loader.exec_module(gk)
root = sys.argv[2]
vals = gk.vault_values(root)
enc = gk._read_vault_enc(root)
extra = (enc or {}).get("extra") or {}
print(json.dumps({"values": vals, "extra": extra}))
"""


def read_vault(proj, env, with_extra=False):
    """Name -> real value (plus hand-written lowercase keys when WITH_EXTRA). Empty if there is no vault."""
    env = dict(env, GATEKEEPER_TESTING="1")
    env.pop("CLAUDE_PROJECT_DIR", None)
    p = subprocess.run([sys.executable, "-c", _CODE, VAULT, proj], capture_output=True, text=True, env=env,
                       timeout=60)
    if p.returncode != 0:
        raise AssertionError("reading the vault failed: " + p.stderr[-500:])
    out = json.loads(p.stdout)
    vals = out["values"]
    if with_extra:
        vals = dict(out["extra"], **vals)
    return vals
