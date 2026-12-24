import os
import re
import sys
import json
import time
import struct
import socket
import signal
import subprocess

from common import (WORK, base_env, log_action, read_json, write_json,
                    is_enabled, open_safe, write_text, valid_host, valid_cidr)
from analyze import parse_dns, get_sni, classify, norm_ip, is_ignored

HUNT_PCAP = os.path.join(WORK, "hunt.pcap")
HUNT_PID = os.path.join(WORK, "hunt.pid")
HUNT_LOG = os.path.join(WORK, "hunt.log")
BLOCKS = os.path.join(WORK, "blocked_hosts.json")
DOMAINS = os.path.join(WORK, "blocked_domains.json")
CHAIN = "APPNET_HOSTS"
DCHAIN = "APPNET_DOMAINS"
IPT = "iptables"
IPT6 = "ip6tables"
FILES = 3          # сколько файлов держим
SIZE_MB = 4        # размер одного файла
FILTER = "tcp port 53 or tcp port 80 or tcp port 443 or tcp port 10808 or tcp port 10809 or udp port 53"
APPSCACHE = os.path.join(WORK, "apps.json")
UIDCACHE = os.path.join(WORK, "hunt_uids.json")
UID_TTL = 900      # сколько секунд помним «ip -> uid» после закрытия сокета
PKG_LIST = "/data/system/packages.list"


def _uid_meta():
    """uid -> {pkg, name} из кэша приложений и packages.list."""
    out = {}
    try:
        data = read_json(APPSCACHE, {})
        if isinstance(data, dict):
            data = data.get("apps", [])
        if isinstance(data, list):
            for a in data:
                if not isinstance(a, dict):
                    continue
                uid = str(a.get("uid", "") or "")
                if uid:
                    out[uid] = {"pkg": a.get("pkg", ""), "name": a.get("name", "")}
    except Exception:
        pass
    try:
        with open(PKG_LIST, "r", errors="ignore") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    out.setdefault(parts[1], {"pkg": parts[0], "name": ""})
    except Exception:
        pass
    return out


def _ss_peer_uids():
    """remote IP -> набор UID по текущим сокетам."""
    try:
        p = subprocess.run(["ss", "-tunap"], capture_output=True, text=True,
                           timeout=8, env=base_env())
        lines = (p.stdout or "").splitlines()
    except Exception:
        return {}
    out = {}
    for line in lines:
        if not line.strip() or line.startswith("Netid"):
            continue
        parts = line.split()
        if len(parts) < 6:
            continue
        peer = parts[5]
        if peer in ("*:*", "0.0.0.0:*", "[::]:*"):
            continue
        src = peer.rsplit(":", 1)[0].strip("[]")
        ip = norm_ip(src)
        if not ip or is_ignored(ip):
            continue
        m = re.search(r"pid=(\d+)", line)
        if not m:
            continue
        try:
            with open("/proc/%s/status" % m.group(1), "r") as f:
                uid = None
                for ln in f:
                    if ln.startswith("Uid:"):
                        uid = ln.split()[1]
                        break
        except Exception:
            uid = None
        if uid and uid.isdigit() and int(uid) >= 10000:
            out.setdefault(ip, set()).add(uid)
    return out


def _peer_uids():
    """remote IP -> набор UID: живые сокеты + короткий кэш прошлых наблюдений.

    Сокет живёт недолго, а панель охоты обновляется раз в 5 с, поэтому
    сопоставление «IP -> приложение» запоминается на UID_TTL секунд.
    """
    now = int(time.time())
    live = _ss_peer_uids()
    cache = read_json(UIDCACHE, {})
    if not isinstance(cache, dict):
        cache = {}
    for ip, uids in live.items():
        cache[ip] = {"uids": sorted(uids), "ts": now}
    for ip in list(cache):
        e = cache.get(ip)
        if not isinstance(e, dict) or now - int(e.get("ts") or 0) > UID_TTL:
            cache.pop(ip, None)
    try:
        write_json(UIDCACHE, cache)
    except Exception:
        pass
    out = {}
    for ip, e in cache.items():
        uids = e.get("uids") if isinstance(e, dict) else None
        if not uids:
            continue
        key = norm_ip(ip)
        if key:
            out[key] = set(str(u) for u in uids)
    return out

def _attach_apps(hosts, uid_filter=None):
    peer = _peer_uids()
    meta = _uid_meta()
    out = []
    for e in hosts:
        uids = set()
        for ip in e.get("ips", []):
            uids.update(peer.get(norm_ip(ip), set()))
        apps = []
        for uid in sorted(uids):
            info = meta.get(uid, {})
            apps.append({"uid": uid, "pkg": info.get("pkg", ""),
                         "name": info.get("name", "") or info.get("pkg", "")})
        e["apps"] = apps
        if uid_filter and str(uid_filter) not in uids:
            continue
        out.append(e)
    return out


def _pcap_files():
    out = []
    if os.path.exists(HUNT_PCAP):
        out.append(HUNT_PCAP)
    for i in range(FILES):
        p = "%s%d" % (HUNT_PCAP, i)
        if os.path.exists(p):
            out.append(p)
    return out


def _pid_is_tcpdump(pid):
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            cmd = f.read().replace(b"\0", b" ").decode("utf-8", "ignore")
    except Exception:
        return False
    return "tcpdump" in cmd and "hunt.pcap" in cmd


def is_running():
    try:
        with open(HUNT_PID) as f:
            pid = int(f.read().strip())
        if pid <= 1:
            return 0
        os.kill(pid, 0)
        # PID мог достаться другому процессу после перезагрузки
        if not _pid_is_tcpdump(pid):
            return 0
        return pid
    except Exception:
        return 0


def start():
    pid = is_running()
    if pid:
        return {"ok": True, "running": True, "pid": pid, "note": "уже идёт"}
    for p in _pcap_files():
        try:
            os.remove(p)
        except OSError:
            pass
    try:
        logf = os.fdopen(open_safe(HUNT_LOG, os.O_WRONLY | os.O_CREAT | os.O_TRUNC), "w")
        proc = subprocess.Popen(
            ["tcpdump", "-i", "any", "-n", "-s", "512", "-U",
             "-C", str(SIZE_MB), "-W", str(FILES),
             "-w", HUNT_PCAP, FILTER],
            stdout=logf, stderr=logf, env=base_env(),
            start_new_session=True,
        )
    except Exception as e:
        return {"ok": False, "error": str(e)}
    time.sleep(0.6)
    if proc.poll() is not None:
        return {"ok": False, "error": "tcpdump не запустился"}
    write_text(HUNT_PID, str(proc.pid))
    log_action("hunt start pid=%s" % proc.pid)
    return {"ok": True, "running": True, "pid": proc.pid}


def stop():
    pid = is_running()
    if not pid:
        return {"ok": True, "running": False}
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.kill(pid, sig)
        except OSError:
            break
        time.sleep(0.4)
        if not is_running():
            break
    try:
        os.remove(HUNT_PID)
    except OSError:
        pass
    log_action("hunt stop pid=%s" % pid)
    return {"ok": True, "running": False}


def _cut(pkt, ip_start):
    ver = pkt[ip_start] >> 4
    if ver == 4:
        if ip_start + 20 > len(pkt):
            return None
        ihl = (pkt[ip_start] & 0x0F) * 4
        src = socket.inet_ntop(socket.AF_INET, pkt[ip_start + 12:ip_start + 16])
        dst = socket.inet_ntop(socket.AF_INET, pkt[ip_start + 16:ip_start + 20])
        proto = pkt[ip_start + 9]
        return src, dst, proto, ip_start + ihl
    if ver == 6:
        if ip_start + 40 > len(pkt):
            return None
        src = socket.inet_ntop(socket.AF_INET6, pkt[ip_start + 8:ip_start + 24])
        dst = socket.inet_ntop(socket.AF_INET6, pkt[ip_start + 24:ip_start + 40])
        proto = pkt[ip_start + 6]
        return src, dst, proto, ip_start + 40
    return None


def _add(hosts, name, t, ip=None, proto=None):
    name = (name or "").strip().rstrip(".")
    if not name or name.startswith("_"):
        return
    e = hosts.get(name)
    if not e:
        e = {"host": name, "count": 0, "first": t, "last": t,
             "protocols": set(), "ips": set()}
        hosts[name] = e
    e["count"] += 1
    e["last"] = max(e["last"], t)
    e["first"] = min(e["first"], t)
    if proto:
        e["protocols"].add(proto)
    if ip and not is_ignored(ip):
        e["ips"].add(norm_ip(ip))


def get_http_host(payload):
    head = payload[:2048]
    if head.startswith(b"CONNECT "):
        line = head.split(b"\r\n", 1)[0]
        parts = line.split()
        if len(parts) >= 2:
            return parts[1].split(b":")[0].decode("latin1", "ignore")
    pos = head.lower().find(b"\r\nhost:")
    if pos >= 0:
        line = head[pos + 7:].split(b"\r\n", 1)[0]
        return line.strip().split(b":")[0].decode("latin1", "ignore")
    return None


def get_socks_host(payload):
    # SOCKS5: 05 01 00 03 <len> <domain> <port>
    if len(payload) >= 7 and payload[0] == 5 and payload[1] == 1 and payload[3] == 3:
        ln = payload[4]
        if 0 < ln <= 255 and len(payload) >= 5 + ln:
            return payload[5:5 + ln].decode("latin1", "ignore")
    return None


def recent(seconds=15, uid=None):
    now = time.time()
    since = now - max(3, seconds)
    hosts = {}
    parsed = 0
    for path in _pcap_files():
        try:
            fh = open(path, "rb")
        except OSError:
            continue
        with fh:
            fh.read(24)
            while True:
                hdr = fh.read(16)
                if len(hdr) < 16:
                    break
                ts, tus, incl, orig = struct.unpack("<IIII", hdr)
                pkt = fh.read(incl)
                if len(pkt) < 40:
                    continue
                t = ts + tus / 1e6
                if t < since - 1:
                    # файл пишется по кругу; старые пакеты не нужны
                    continue
                ip_start = -1
                for off in (14, 16, 20):
                    if off < len(pkt) and (pkt[off] >> 4) in (4, 6):
                        ip_start = off
                        break
                if ip_start < 0:
                    continue
                cut = _cut(pkt, ip_start)
                if not cut:
                    continue
                src, dst, proto, poff = cut
                payload = pkt[poff:]
                sport = dport = 0
                if proto == 6 and len(pkt) >= poff + 20:
                    ihl = (pkt[poff] >> 4) * 4
                    sport, dport = struct.unpack(">HH", pkt[poff:poff + 4])
                    payload = pkt[poff + ihl:]
                elif proto == 17 and len(pkt) >= poff + 8:
                    sport, dport = struct.unpack(">HH", pkt[poff:poff + 4])
                    payload = pkt[poff + 8:]

                if proto == 17 and (sport == 53 or dport == 53):
                    qname, answers = parse_dns(payload)
                    if qname:
                        _add(hosts, qname, t, None, "DNS")
                    for ip, name in answers:
                        if is_ignored(ip) or not name:
                            continue
                        _add(hosts, name, t, ip, "DNS")
                    parsed += 1
                elif proto == 6:
                    sni = get_sni(payload)
                    if sni:
                        _add(hosts, sni, t, dst if dport == 443 else src, "TLS")
                        parsed += 1
                    http = get_http_host(payload)
                    if http:
                        _add(hosts, http, t, None, "HTTP")
                        parsed += 1
                    socks = get_socks_host(payload)
                    if socks:
                        _add(hosts, socks, t, None, "SOCKS")
                        parsed += 1

    out = []
    for e in hosts.values():
        if e["last"] < since:
            continue
        rec, reason = classify(e["host"])
        out.append({
            "host": e["host"],
            "count": e["count"],
            "age": int(max(0, now - e["last"])),
            "first": e["first"],
            "last": e["last"],
            "protocols": sorted(e["protocols"]),
            "ips": sorted(e["ips"])[:12],
            "recommendation": rec,
            "reason": reason,
        })
    out.sort(key=lambda x: (x["last"], x["count"]), reverse=True)
    out = _attach_apps(out, uid)
    return {
        "ok": True,
        "running": bool(is_running()),
        "window": seconds,
        "hosts": out,
        "filter_uid": str(uid) if uid else "",
        "counts": {
            "hosts": len(out),
            "to_block": sum(1 for h in out if h["recommendation"] == "Можно блокировать"),
        },
    }


def _run(args, timeout=20):
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=timeout, env=base_env())
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except Exception as e:
        return -1, "", str(e)


def _ensure_chain(tool):
    _run([tool, "-N", CHAIN])
    code, _, _ = _run([tool, "-C", "OUTPUT", "-j", CHAIN])
    if code != 0:
        _run([tool, "-I", "OUTPUT", "1", "-j", CHAIN])


def _add_rule(tool, ip):
    code, _, _ = _run([tool, "-C", CHAIN, "-d", ip, "-j", "DROP"])
    if code == 0:
        return True, "already"
    code, out, err = _run([tool, "-A", CHAIN, "-d", ip, "-j", "DROP"])
    return code == 0, (out + err).strip()


def _del_rule(tool, ip):
    _run([tool, "-D", CHAIN, "-d", ip, "-j", "DROP"])


def _resolve_host(host):
    ips = set()
    try:
        for fam, _, _, _, sockaddr in socket.getaddrinfo(host, None):
            ip = norm_ip(sockaddr[0])
            if ip and not is_ignored(ip):
                ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


def block_host(host, ips_arg=""):
    if not is_enabled():
        return {"ok": False, "error": "Модуль выключен"}
    host = valid_host(host, allow_wildcard=False)
    if not host:
        return {"ok": False, "error": "неверный хост"}
    ips = []
    if ips_arg:
        for x in str(ips_arg).split(","):
            v = valid_cidr(x)
            if v:
                ips.append(v)
    if not ips:
        ips = _resolve_host(host)
    if not ips:
        return {"ok": False, "error": "не удалось определить IP хоста"}

    data = read_json(BLOCKS, {})
    entry = data.get(host, {"ips": [], "ts": 0})
    added, errors = [], []
    for ip in ips:
        tool = IPT6 if ":" in ip else IPT
        _ensure_chain(tool)
        ok, msg = _add_rule(tool, ip)
        if ok:
            added.append(ip)
        else:
            errors.append("%s: %s" % (ip, msg))
    if not added:
        return {"ok": False, "error": "; ".join(errors) or "не удалось добавить правило"}

    entry["ips"] = sorted(set(entry.get("ips", [])) | set(added))
    entry["ts"] = int(time.time())
    data[host] = entry
    write_json(BLOCKS, data)
    log_action("hunt block %s -> %s" % (host, ",".join(added)))
    return {"ok": True, "host": host, "ips": added, "errors": errors}


def unblock_host(host):
    host = valid_host(host, allow_wildcard=False)
    if not host:
        return {"ok": False, "error": "неверный хост"}
    data = read_json(BLOCKS, {})
    entry = data.pop(host, None)
    if not entry:
        return {"ok": True, "host": host, "ips": [], "note": "не был заблокирован"}
    for ip in entry.get("ips", []):
        ip = valid_cidr(ip)
        if not ip:
            continue
        tool = IPT6 if ":" in ip else IPT
        _del_rule(tool, ip)
    write_json(BLOCKS, data)
    log_action("hunt unblock %s" % host)
    return {"ok": True, "host": host, "ips": entry.get("ips", [])}


def _ensure_domain_chain(tool):
    _run([tool, "-N", DCHAIN])
    code, _, _ = _run([tool, "-C", "OUTPUT", "-j", DCHAIN])
    if code != 0:
        _run([tool, "-I", "OUTPUT", "1", "-j", DCHAIN])


def _pattern_base(host):
    """Оставляем для совместимости: нормализация домена с проверкой."""
    return valid_host(host, allow_wildcard=True)


def _domain_specs(host):
    return [
        ["-p", "tcp", "--dport", "443", "-m", "string", "--string", host,
         "--algo", "bm", "--to", "1500", "-j", "DROP"],
        ["-p", "tcp", "--dport", "80", "-m", "string", "--string", "Host: " + host,
         "--algo", "bm", "--to", "1500", "-j", "DROP"],
    ]


def _add_domain_rule(tool, spec):
    code, _, _ = _run([tool, "-C", DCHAIN] + spec)
    if code == 0:
        return True, "already"
    code, out, err = _run([tool, "-A", DCHAIN] + spec)
    return code == 0, (out + err).strip()


def _del_domain_rule(tool, spec):
    _run([tool, "-D", DCHAIN] + spec)


def block_domain(host):
    if not is_enabled():
        return {"ok": False, "error": "Модуль выключен"}
    host = _pattern_base(host)
    if not host:
        return {"ok": False, "error": "неверный домен"}
    added, errors = [], []
    for tool in (IPT, IPT6):
        _ensure_domain_chain(tool)
        for spec in _domain_specs(host):
            ok, msg = _add_domain_rule(tool, spec)
            if ok:
                added.append(tool)
            else:
                errors.append("%s: %s" % (tool, msg))
    if not added:
        return {"ok": False, "error": "; ".join(errors) or "не удалось добавить правило"}
    data = read_json(DOMAINS, {})
    data[host] = {"ts": int(time.time())}
    write_json(DOMAINS, data)
    log_action("hunt block domain %s" % host)
    return {"ok": True, "host": host, "mode": "domain", "errors": errors}


def unblock_domain(host):
    host = _pattern_base(host)
    if not host:
        return {"ok": False, "error": "неверный домен"}
    data = read_json(DOMAINS, {})
    if host not in data:
        return {"ok": True, "host": host, "mode": "domain", "note": "не был заблокирован"}
    for tool in (IPT, IPT6):
        for spec in _domain_specs(host):
            _del_domain_rule(tool, spec)
    data.pop(host, None)
    write_json(DOMAINS, data)
    log_action("hunt unblock domain %s" % host)
    return {"ok": True, "host": host, "mode": "domain"}


def blocked_hosts():
    data = read_json(BLOCKS, {})
    out = []
    for host, entry in data.items():
        out.append({"host": host, "ips": entry.get("ips", []), "ts": entry.get("ts", 0)})
    out.sort(key=lambda x: x.get("ts", 0), reverse=True)
    dom = read_json(DOMAINS, {})
    dout = []
    for host, entry in dom.items():
        dout.append({"host": host, "ts": entry.get("ts", 0)})
    dout.sort(key=lambda x: x.get("ts", 0), reverse=True)
    return {"ok": True, "blocked": out, "domains": dout}


def suspend_blocks():
    data = read_json(BLOCKS, {})
    for host, entry in data.items():
        for ip in entry.get("ips", []):
            ip = valid_cidr(ip)
            if not ip:
                continue
            tool = IPT6 if ":" in ip else IPT
            _del_rule(tool, ip)
    dom = read_json(DOMAINS, {})
    for host in dom:
        for tool in (IPT, IPT6):
            for spec in _domain_specs(host):
                _del_domain_rule(tool, spec)
    for tool in (IPT, IPT6):
        _run([tool, "-D", "OUTPUT", "-j", CHAIN])
        _run([tool, "-F", CHAIN])
        _run([tool, "-X", CHAIN])
        _run([tool, "-D", "OUTPUT", "-j", DCHAIN])
        _run([tool, "-F", DCHAIN])
        _run([tool, "-X", DCHAIN])
    log_action("suspend blocks")
    return {"ok": True}


def restore_blocks():
    data = read_json(BLOCKS, {})
    n = 0
    for host, entry in data.items():
        for ip in entry.get("ips", []):
            ip = valid_cidr(ip)
            if not ip:
                continue
            tool = IPT6 if ":" in ip else IPT
            _ensure_chain(tool)
            ok, _ = _add_rule(tool, ip)
            if ok:
                n += 1
    dom = read_json(DOMAINS, {})
    dn = 0
    for host in dom:
        for tool in (IPT, IPT6):
            _ensure_domain_chain(tool)
            for spec in _domain_specs(host):
                ok, _ = _add_domain_rule(tool, spec)
                if ok:
                    dn += 1
    return {"ok": True, "hosts": len(data), "rules": n,
            "domains": len(dom), "domain_rules": dn}


def clear_blocks():
    data = read_json(BLOCKS, {})
    for host, entry in data.items():
        for ip in entry.get("ips", []):
            ip = valid_cidr(ip)
            if not ip:
                continue
            tool = IPT6 if ":" in ip else IPT
            _del_rule(tool, ip)
    write_json(BLOCKS, {})
    dom = read_json(DOMAINS, {})
    for host in dom:
        for tool in (IPT, IPT6):
            for spec in _domain_specs(host):
                _del_domain_rule(tool, spec)
    write_json(DOMAINS, {})
    for tool in (IPT, IPT6):
        _run([tool, "-D", "OUTPUT", "-j", CHAIN])
        _run([tool, "-F", CHAIN])
        _run([tool, "-X", CHAIN])
        _run([tool, "-D", "OUTPUT", "-j", DCHAIN])
        _run([tool, "-F", DCHAIN])
        _run([tool, "-X", DCHAIN])
    log_action("hunt clear blocks")
    return {"ok": True}


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "recent"
    if cmd == "start":
        res = start()
    elif cmd == "stop":
        res = stop()
    elif cmd == "status":
        pid = is_running()
        res = {"ok": True, "running": bool(pid), "pid": pid}
    elif cmd == "block":
        res = block_host(sys.argv[2] if len(sys.argv) > 2 else "",
                         sys.argv[3] if len(sys.argv) > 3 else "")
    elif cmd == "unblock":
        res = unblock_host(sys.argv[2] if len(sys.argv) > 2 else "")
    elif cmd == "block_domain":
        res = block_domain(sys.argv[2] if len(sys.argv) > 2 else "")
    elif cmd == "unblock_domain":
        res = unblock_domain(sys.argv[2] if len(sys.argv) > 2 else "")
    elif cmd == "foreground":
        import tools as _tools
        res = _tools.foreground()
    elif cmd == "blocked":
        res = blocked_hosts()
    elif cmd == "restore_blocks":
        res = restore_blocks()
    elif cmd == "suspend_blocks":
        res = suspend_blocks()
    elif cmd == "clear_blocks":
        res = clear_blocks()
    else:
        secs = int(sys.argv[2]) if len(sys.argv) > 2 else 15
        uid = sys.argv[3] if len(sys.argv) > 3 else None
        fg = None
        if uid == "fg":
            import tools as _tools
            fg = _tools.foreground()
            uid = fg.get("uid") or None
            if not uid:
                res = {"ok": True, "running": bool(is_running()), "window": secs,
                       "hosts": [], "foreground": fg,
                       "counts": {"hosts": 0, "to_block": 0}}
                print(json.dumps(res, ensure_ascii=False))
                sys.exit(0)
        res = recent(secs, uid)
        res["foreground"] = fg
    print(json.dumps(res, ensure_ascii=False))
