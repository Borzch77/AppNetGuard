import os
import sys
import time
import subprocess
import json
import re

from common import WORK, REPORT, set_state, atomic_write, write_json, ensure_dir, base_env
import analyze

SS_LOG = os.path.join(WORK, "ss.log")
PCAP = os.path.join(WORK, "raw.pcap")
STOP = os.path.join(WORK, "stop.signal")
TCPDUMP_LOG = os.path.join(WORK, "tcpdump.log")


PID_RE = re.compile(r"pid=(\d+)")
_pid_uid_cache = {}


def _pid_uid(pid):
    if pid in _pid_uid_cache:
        return _pid_uid_cache[pid]
    uid = None
    try:
        with open("/proc/%d/status" % int(pid)) as f:
            for line in f:
                if line.startswith("Uid:"):
                    uid = line.split()[1]
                    break
    except Exception:
        uid = None
    _pid_uid_cache[pid] = uid
    return uid


def _line_uid(line):
    # Некоторые сборки ss показывают "uid:XXXX"; Android toybox — только pid=
    m = re.search(r"uid:(\d+)", line)
    if m:
        return m.group(1)
    m = PID_RE.search(line)
    if m:
        return _pid_uid(m.group(1))
    return None


def _cleanup():
    for p in (SS_LOG, PCAP, STOP):
        try:
            os.remove(p)
        except OSError:
            pass


def run(uid, duration):
    ensure_dir()
    _cleanup()
    set_state("running", 0, "Подготовка к захвату трафика...")

    td = None
    try:
        td = subprocess.Popen(
            ["tcpdump", "-i", "any", "-n", "-s", "0", "-w", PCAP, "-U", "ip or ip6"],
            stdout=subprocess.DEVNULL,
            stderr=open(TCPDUMP_LOG, "w"),
            env=base_env(),
        )
    except Exception as e:
        set_state("error", 0, "Не удалось запустить tcpdump: %s" % e)
        return

    start = time.time()
    target_uid = str(uid)
    try:
        with open(SS_LOG, "w") as f:
            while True:
                elapsed = time.time() - start
                if duration > 0 and elapsed >= duration:
                    break
                if os.path.exists(STOP):
                    break
                try:
                    out = subprocess.run(["ss", "-tunap"], capture_output=True,
                                         text=True, timeout=6, env=base_env()).stdout
                    now = time.time()
                    for line in out.splitlines():
                        if "users:" not in line and "uid:" not in line:
                            continue
                        if _line_uid(line) == target_uid:
                            f.write("%.3f\t%s\n" % (now, line.strip()))
                    f.flush()
                except Exception:
                    pass

                if duration > 0:
                    prog = min(98, int(elapsed / duration * 100))
                    left = max(0, int(duration - elapsed))
                    set_state("running", prog, "Сбор трафика… осталось %d с" % left)
                else:
                    set_state("running", min(98, int(elapsed)), "Сбор трафика… %d с" % int(elapsed))
                time.sleep(1.0)
    finally:
        try:
            td.terminate()
            td.wait(timeout=5)
        except Exception:
            try:
                td.kill()
            except Exception:
                pass

    set_state("analyzing", 99, "Обработка пакетов и доменов...")
    try:
        result = analyze.build_report(uid)
        write_json(REPORT, result)
        n = len(result["hosts"])
        note = "" if result["meta"]["complete"] else " (данные неполные: соединения не пойманы)"
        set_state("done", 100, "Готово. Найдено хостов: %d%s" % (n, note),
                  {"hosts": n, "complete": result["meta"]["complete"]})
    except Exception as e:
        set_state("error", 100, "Ошибка анализа: %s" % e)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: monitor.py <uid> [duration]")
        sys.exit(1)
    uid_val = sys.argv[1]
    dur_val = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    run(uid_val, dur_val)
