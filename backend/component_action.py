import sys
import json
import re
import subprocess

from common import base_env, log_action

COMP_RE = re.compile(r"^[A-Za-z0-9_.]+/[A-Za-z0-9_.$]+$")


def _run(args, timeout=30):
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=timeout, env=base_env())
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except Exception as e:
        return -1, "", str(e)


def act(mode, comp):
    if mode not in ("disable", "enable"):
        return {"ok": False, "error": "неизвестное действие"}
    if not COMP_RE.match(comp or ""):
        return {"ok": False, "error": "неверный компонент"}

    rc, out, err = _run(["pm", mode, "--user", "0", comp])
    text = (out + "\n" + err).strip()
    state = "disabled" if "disabled" in text else ("enabled" if "enabled" in text else "?")
    ok = rc == 0 and state != "?"
    log_action("%s component %s rc=%s %s" % (mode, comp, rc, text[:160]))
    return {"ok": ok, "state": state, "output": text}


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    comp = sys.argv[2] if len(sys.argv) > 2 else ""
    print(json.dumps(act(mode, comp), ensure_ascii=False))
