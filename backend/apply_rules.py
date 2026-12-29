import subprocess
import sys
import socket
import json
import os
import time

from common import (RULES, SELECTION, WORK, read_json, write_json, log_action,
                    base_env, is_enabled, set_enabled, valid_uid, valid_host,
                    valid_cidr, valid_component, as_list, valid_source)
import hunt

IPT = "iptables"
IPT6 = "ip6tables"


def _run(args, timeout=30):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=base_env())
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return 99, str(e)


def _load():
    data = read_json(RULES, {})
    data.setdefault("ip_rules", [])
    data.setdefault("domain_rules", [])
    data.setdefault("components", [])
    data.setdefault("whitelist", {})
    return data


def _save(data):
    write_json(RULES, data)


def _family(cidr):
    return IPT6 if ":" in cidr else IPT


def _add_ip(uid, cidr):
    uid = valid_uid(uid)
    cidr = valid_cidr(cidr)
    if not uid or not cidr:
        return "invalid"
    tool = _family(cidr)
    check = [tool, "-C", "OUTPUT", "-m", "owner", "--uid-owner", uid, "-d", cidr, "-j", "DROP"]
    code, _ = _run(check)
    if code == 0:
        return "exists"
    code, out = _run([tool, "-A", "OUTPUT", "-m", "owner", "--uid-owner", uid, "-d", cidr, "-j", "DROP"])
    return "ok" if code == 0 else "fail: %s" % out.strip()


def _del_ip(uid, cidr):
    uid = valid_uid(uid)
    cidr = valid_cidr(cidr)
    if not uid or not cidr:
        return
    tool = _family(cidr)
    # Удаляем все совпадающие правила (на случай дублей)
    for _ in range(6):
        code, _ = _run([tool, "-C", "OUTPUT", "-m", "owner", "--uid-owner", uid, "-d", cidr, "-j", "DROP"])
        if code != 0:
            break
        _run([tool, "-D", "OUTPUT", "-m", "owner", "--uid-owner", uid, "-d", cidr, "-j", "DROP"])


def _chain(uid):
    return "APPNET_WL_%s" % uid

def _parse_ports(value):
    """Разбирает список портов (строка '443,80,6447' или список). None => None."""
    if value is None:
        return None
    if isinstance(value, str):
        raw = value.split(",")
    elif isinstance(value, (list, tuple)):
        raw = list(value)
    else:
        raise ValueError("ports")
    out = []
    for p in raw:
        s = str(p).strip()
        if not s or not s.isdigit():
            raise ValueError("ports")
        n = int(s)
        if n < 1 or n > 65535:
            raise ValueError("ports")
        if n not in out:
            out.append(n)
    if not out:
        raise ValueError("ports")
    return out


def _domain_ports(entry):
    """Порты правила: [443, 80] по умолчанию; 443/иные — SNI, 80 — Host."""
    ports = entry.get("ports") if isinstance(entry, dict) else entry
    try:
        parsed = _parse_ports(ports)
    except ValueError:
        parsed = None
    return parsed if parsed else [443, 80]


def _sni_specs(uid, domain, ports=None):
    """Правила блокировки домена для UID: owner + строка TLS SNI/Host по портам."""
    base = ["-m", "owner", "--uid-owner", uid, "-p", "tcp"]
    specs = []
    for port in _domain_ports(ports):
        needle = ("Host: " + domain) if port == 80 else domain
        specs.append(base + ["--dport", str(port), "-m", "string", "--string", needle,
                             "--algo", "bm", "--to", "1500", "-j", "DROP"])
    return specs


def _add_domain_uid(uid, domain, ports=None):
    """Блокировка домена только для приложения — по SNI/Host, без списка IP."""
    uid = valid_uid(uid)
    domain = valid_host(domain)
    if not uid or not domain:
        return "invalid"
    added = 0
    for tool in (IPT, IPT6):
        for spec in _sni_specs(uid, domain, ports):
            code, _ = _run([tool, "-C", "OUTPUT"] + spec)
            if code == 0:
                added += 1
                continue
            code, out = _run([tool, "-A", "OUTPUT"] + spec)
            if code == 0:
                added += 1
            else:
                log_action("domain sni fail uid=%s %s: %s" % (uid, domain, out.strip()[:120]))
    return "ok" if added else "fail"


def _del_domain_uid(uid, domain, ports=None):
    uid = valid_uid(uid)
    domain = valid_host(domain)
    if not uid or not domain:
        return
    for tool in (IPT, IPT6):
        for spec in _sni_specs(uid, domain, ports):
            for _ in range(4):
                code, _ = _run([tool, "-C", "OUTPUT"] + spec)
                if code != 0:
                    break
                _run([tool, "-D", "OUTPUT"] + spec)


def _wl_hook(tool, uid, chain):
    code, _ = _run([tool, "-C", "OUTPUT", "-m", "owner", "--uid-owner", str(uid), "-j", chain])
    if code != 0:
        _run([tool, "-I", "OUTPUT", "1", "-m", "owner", "--uid-owner", str(uid), "-j", chain])


def _wl_apply(uid, ips, domains):
    chain = _chain(uid)
    for tool in (IPT, IPT6):
        _run([tool, "-N", chain])
        _run([tool, "-F", chain])
        _wl_hook(tool, uid, chain)
        _run([tool, "-A", chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
        if tool == IPT6:
            _run([tool, "-A", chain, "-d", "::1/128", "-j", "ACCEPT"])
        else:
            _run([tool, "-A", chain, "-d", "127.0.0.0/8", "-j", "ACCEPT"])
        _run([tool, "-A", chain, "-p", "udp", "--dport", "53", "-j", "ACCEPT"])
        _run([tool, "-A", chain, "-p", "tcp", "--dport", "53", "-j", "ACCEPT"])
        for domain in domains:
            _run([tool, "-A", chain, "-p", "tcp", "--dport", "443",
                  "-m", "string", "--string", domain, "--algo", "bm", "--to", "1500", "-j", "ACCEPT"])
            _run([tool, "-A", chain, "-p", "tcp", "--dport", "80",
                  "-m", "string", "--string", "Host: " + domain, "--algo", "bm", "--to", "1500", "-j", "ACCEPT"])
        for ip in ips:
            if (":" in ip) == (tool == IPT6):
                _run([tool, "-A", chain, "-d", ip, "-j", "ACCEPT"])
        _run([tool, "-A", chain, "-j", "DROP"])


def _wl_clear(uid):
    chain = _chain(uid)
    for tool in (IPT, IPT6):
        for _ in range(6):
            code, _ = _run([tool, "-C", "OUTPUT", "-m", "owner", "--uid-owner", str(uid), "-j", chain])
            if code != 0:
                break
            _run([tool, "-D", "OUTPUT", "-m", "owner", "--uid-owner", str(uid), "-j", chain])
        _run([tool, "-F", chain])
        _run([tool, "-X", chain])


def _apply_allow(uid, sel, data):
    results = {"mode": "allow", "allowed_ips": 0, "domains": 0, "warnings": []}
    for r in list(data["ip_rules"]):
        if str(r["uid"]) == uid:
            _del_ip(uid, r["cidr"])
            data["ip_rules"].remove(r)
    for r in list(data["domain_rules"]):
        if str(r["uid"]) == uid:
            _del_domain_uid(uid, r.get("domain", ""), _domain_ports(r))
    data["domain_rules"] = [r for r in data["domain_rules"] if str(r["uid"]) != uid]

    ips = set()
    for ip in as_list(sel.get("ips")):
        v = valid_cidr(ip)
        if v:
            ips.add(v)
        elif str(ip).strip():
            results["warnings"].append("Пропущен неверный адрес")
    domains = []
    for domain in as_list(sel.get("domains")):
        domain = valid_host(domain)
        if not domain:
            results["warnings"].append("Пропущен неверный домен")
            continue
        domains.append(domain)
        resolved = [x for x in _resolve(domain) if valid_cidr(x)]
        if not resolved:
            results["warnings"].append("Домен не разрешён: %s" % domain)
        ips.update(resolved)

    ips = sorted(ips)
    _wl_apply(uid, ips, domains)
    data.setdefault("whitelist", {})[uid] = {
        "ips": ips, "domains": domains, "ts": int(time.time())
    }
    _save(data)
    results["allowed_ips"] = len(ips)
    results["domains"] = len(domains)
    log_action("apply allow uid=%s ips=%d domains=%d" % (uid, len(ips), len(domains)))
    return {"ok": True, "result": results}


def _known_uids(data):
    uids = set()
    for r in data.get("ip_rules", []):
        uids.add(str(r.get("uid", "")))
    for r in data.get("domain_rules", []):
        uids.add(str(r.get("uid", "")))
    for u in data.get("whitelist", {}):
        uids.add(str(u))
    return uids


def _rule_uid(parts):
    try:
        i = parts.index("--uid-owner")
        return parts[i + 1]
    except (ValueError, IndexError):
        return None


def _remove_legacy(data=None):
    """Удаляет только старые правила модуля (UID из rules.json)."""
    data = data if data is not None else _load()
    uids = _known_uids(data)
    if not uids:
        return
    for tool in (IPT, IPT6):
        code, out = _run([tool, "-S", "OUTPUT"])
        if code != 0:
            continue
        for line in out.splitlines():
            if ("-m owner --uid-owner" in line and "REJECT" in line
                    and "icmp-port-unreachable" in line):
                parts = line.split()[1:]
                if _rule_uid(parts) in uids:
                    _run([tool, "-D"] + parts)


def _resolve(domain):
    ips = set()
    try:
        for info in socket.getaddrinfo(domain, None):
            ips.add(info[4][0])
    except Exception:
        pass
    return sorted(ips)


def apply_selection(path=SELECTION):
    if not is_enabled():
        return {"ok": False, "error": "Модуль выключен"}
    sel = read_json(path, None)
    if not sel:
        return {"ok": False, "error": "Выбор не найден"}
    uid = valid_uid(sel.get("uid"))
    if not uid:
        return {"ok": False, "error": "Блокировка системных и общих UID запрещена"}

    mode = sel.get("mode", "block")
    data = _load()
    if mode == "allow":
        return _apply_allow(uid, sel, data)

    _wl_clear(uid)
    data.get("whitelist", {}).pop(uid, None)
    results = {"mode": "block", "ips_added": 0, "domains_added": 0, "components": [], "warnings": []}

    for cidr in as_list(sel.get("ips")):
        cidr = valid_cidr(cidr)
        if not cidr:
            results["warnings"].append("Пропущен неверный адрес")
            continue
        key = {"uid": uid, "cidr": cidr}
        if key not in data["ip_rules"]:
            st = _add_ip(uid, cidr)
            if st in ("ok", "exists"):
                data["ip_rules"].append(key)
                results["ips_added"] += 1
            else:
                results["warnings"].append("%s: %s" % (cidr, st))
        else:
            _add_ip(uid, cidr)

    for domain in as_list(sel.get("domains")):
        domain = valid_host(domain)
        if not domain:
            results["warnings"].append("Пропущен неверный домен")
            continue
        entry = None
        for r in data["domain_rules"]:
            if str(r.get("uid")) == uid and r.get("domain") == domain:
                entry = r
                break
        if entry is None:
            entry = {"uid": uid, "domain": domain, "mode": "sni", "ips": []}
            data["domain_rules"].append(entry)
            results["domains_added"] += 1
        # Старые IP-правила от прошлой (IP-based) версии убираем: они шире
        # и оставляли в списке десятки адресов.
        for ip in list(entry.get("ips") or []):
            v = valid_cidr(ip)
            if v:
                _del_ip(uid, v)
                data["ip_rules"] = [r for r in data["ip_rules"]
                                    if not (str(r["uid"]) == uid and r["cidr"] == v)]
        entry["ips"] = []
        st = _add_domain_uid(uid, domain, _domain_ports(entry))
        if st != "ok":
            results["warnings"].append("Домен %s: правило не добавлено" % domain)
        if sel.get("ip_fallback"):
            for ip in [x for x in _resolve(domain) if valid_cidr(x)]:
                k2 = {"uid": uid, "cidr": ip}
                if k2 not in data["ip_rules"]:
                    if _add_ip(uid, ip) in ("ok", "exists"):
                        data["ip_rules"].append(k2)
                        results["ips_added"] += 1
                entry["ips"] = sorted(set(entry.get("ips") or []) | {ip})

    for comp in as_list(sel.get("components")):
        comp = valid_component(comp)
        if not comp:
            results["warnings"].append("Пропущен неверный компонент")
            continue
        key = {"pkg": comp.split("/")[0], "component": comp}
        code, out = _run(["pm", "disable-user", "--user", "0", comp])
        if code == 0:
            if key not in data["components"]:
                data["components"].append(key)
            results["components"].append(comp)
        else:
            results["warnings"].append("Компонент %s: %s" % (comp, out.strip()[:120]))

    _save(data)
    log_action("apply uid=%s ips=%d domains=%d comps=%d" % (
        uid, results["ips_added"], results["domains_added"], len(results["components"])))
    return {"ok": True, "result": results}


def remove_ip(uid, cidr):
    uid = valid_uid(uid)
    cidr = valid_cidr(cidr)
    if not uid or not cidr:
        return {"ok": False, "error": "неверный UID или адрес"}
    data = _load()
    _del_ip(uid, cidr)
    data["ip_rules"] = [r for r in data["ip_rules"]
                        if not (str(r["uid"]) == uid and r["cidr"] == cidr)]
    _save(data)
    log_action("remove_ip uid=%s cidr=%s" % (uid, cidr))
    return {"ok": True}


def _domain_ips(entry):
    ips = set()
    for ip in entry.get("ips") or []:
        v = valid_cidr(ip)
        if v:
            ips.add(v)
    return ips


def _domain_entry(data, uid, domain):
    for r in data["domain_rules"]:
        if str(r.get("uid")) == uid and r.get("domain") == domain:
            return r
    return None


def _remove_domain_data(data, uid, domain, entry):
    stored = _domain_ips(entry) if entry else set()
    data["domain_rules"] = [r for r in data["domain_rules"]
                            if not (str(r.get("uid")) == uid
                                    and r.get("domain") == domain)]
    _del_domain_uid(uid, domain, _domain_ports(entry))
    # Убираем IP-правила, оставшиеся от старой IP-based блокировки доменов.
    candidates = stored | {ip for ip in _resolve(domain) if valid_cidr(ip)}
    needed = set()
    for r in data["domain_rules"]:
        if str(r.get("uid")) == uid:
            needed.update(_domain_ips(r))
    for ip in candidates - needed:
        _del_ip(uid, ip)
        data["ip_rules"] = [r for r in data["ip_rules"]
                            if not (str(r["uid"]) == uid and r["cidr"] == ip)]


def add_domain(uid, domain, source=None, ports=None):
    """Добавляет пер-UID доменное правило с меткой владельца и портами.

    Чужое правило (без source или с другим source) не перезаписывается:
    status=exists_foreign, owned=false. Порты по умолчанию: 443,80
    (443 и остальные — SNI, 80 — Host). Владелец может сменить свои порты.
    """
    uid = valid_uid(uid)
    domain = valid_host(domain)
    if source is not None:
        source = valid_source(source)
        if not source:
            return {"ok": False, "error": "неверный источник"}
    try:
        new_ports = _parse_ports(ports)
    except ValueError:
        return {"ok": False, "error": "неверные порты"}
    if not uid or not domain:
        return {"ok": False, "error": "неверный UID или домен"}
    if not is_enabled():
        return {"ok": False, "error": "AppNet Guard приостановлен"}
    data = _load()
    entry = _domain_entry(data, uid, domain)
    if entry is not None:
        owner = entry.get("source") or None
        if owner != source:
            return {"ok": True, "status": "exists_foreign", "owned": False,
                    "added": False, "uid": uid, "domain": domain, "owner": owner}
        old_ports = _domain_ports(entry)
        target_ports = old_ports if new_ports is None else new_ports
        if new_ports is not None and target_ports != old_ports:
            _del_domain_uid(uid, domain, old_ports)
            st = _add_domain_uid(uid, domain, target_ports)
            if st != "ok":
                _add_domain_uid(uid, domain, old_ports)
                return {"ok": False, "error": "не удалось применить правило: %s" % st}
            if target_ports == [443, 80]:
                entry.pop("ports", None)
            else:
                entry["ports"] = target_ports
            _save(data)
            log_action("add_domain uid=%s domain=%s source=%s ports=%s (updated)" % (
                uid, domain, source or "-", ",".join(str(p) for p in target_ports)))
            return {"ok": True, "status": "updated", "owned": True, "added": False,
                    "updated": True, "uid": uid, "domain": domain, "source": source,
                    "ports": target_ports}
        st = _add_domain_uid(uid, domain, target_ports)
        if st != "ok":
            return {"ok": False, "error": "не удалось применить правило: %s" % st}
        return {"ok": True, "status": "exists", "owned": True, "added": False,
                "uid": uid, "domain": domain, "source": source, "ports": target_ports}
    target_ports = new_ports if new_ports is not None else [443, 80]
    st = _add_domain_uid(uid, domain, target_ports)
    if st != "ok":
        return {"ok": False, "error": "не удалось применить правило: %s" % st}
    entry = {"uid": uid, "domain": domain, "mode": "sni", "ips": []}
    if source:
        entry["source"] = source
    if target_ports != [443, 80]:
        entry["ports"] = target_ports
    data["domain_rules"].append(entry)
    _save(data)
    log_action("add_domain uid=%s domain=%s source=%s ports=%s" % (
        uid, domain, source or "-", ",".join(str(p) for p in target_ports)))
    return {"ok": True, "status": "added", "owned": True, "added": True,
            "uid": uid, "domain": domain, "source": source, "ports": target_ports}


def remove_domain(uid, domain, source=None):
    uid = valid_uid(uid)
    domain = valid_host(domain)
    if source is not None:
        source = valid_source(source)
        if not source:
            return {"ok": False, "error": "неверный источник"}
    if not uid or not domain:
        return {"ok": False, "error": "неверный UID или домен"}
    data = _load()
    entry = _domain_entry(data, uid, domain)
    if source is not None:
        if entry is None:
            return {"ok": True, "status": "absent", "removed": False,
                    "uid": uid, "domain": domain, "source": source}
        owner = entry.get("source") or None
        if owner != source:
            return {"ok": True, "status": "not_owned", "removed": False,
                    "uid": uid, "domain": domain, "owner": owner, "source": source}
    _remove_domain_data(data, uid, domain, entry)
    _save(data)
    log_action("remove_domain uid=%s domain=%s source=%s" % (uid, domain, source or "-"))
    if entry is None:
        return {"ok": True, "status": "absent", "removed": False, "uid": uid, "domain": domain}
    return {"ok": True, "status": "removed", "removed": True, "uid": uid, "domain": domain}


def remove_whitelist(uid):
    uid = valid_uid(uid)
    if not uid:
        return {"ok": False, "error": "неверный UID"}
    data = _load()
    _wl_clear(uid)
    data.get("whitelist", {}).pop(uid, None)
    _save(data)
    log_action("remove_whitelist uid=%s" % uid)
    return {"ok": True}


def suspend():
    data = _load()
    for r in list(data["ip_rules"]):
        _del_ip(r["uid"], r["cidr"])
    for r in data["domain_rules"]:
        _del_domain_uid(r["uid"], r.get("domain", ""), _domain_ports(r))
        for ip in _domain_ips(r):
            _del_ip(r["uid"], ip)
    for c in data["components"]:
        _run(["pm", "enable", "--user", "0", c["component"]])
    for uid in list(data.get("whitelist", {}).keys()):
        _wl_clear(uid)
    _remove_legacy(data)
    try:
        hunt.stop()
        hunt.suspend_blocks()
    except Exception:
        pass
    set_enabled(False)
    log_action("suspend")
    return {"ok": True}


def resume():
    set_enabled(True)
    restore()
    try:
        hunt.restore_blocks()
    except Exception:
        pass
    log_action("resume")
    return {"ok": True}


def status():
    return {"ok": True, "enabled": is_enabled()}


def restore():
    data = _load()
    _remove_legacy(data)
    applied = 0
    for r in list(data["ip_rules"]):
        st = _add_ip(r["uid"], r["cidr"])
        if st in ("ok", "exists"):
            applied += 1
    migrated = 0
    for r in data["domain_rules"]:
        # Миграция старых IP-based правил на SNI: убираем распухший список IP.
        for ip in _domain_ips(r):
            _del_ip(r["uid"], ip)
            data["ip_rules"] = [x for x in data["ip_rules"]
                                if not (str(x["uid"]) == str(r["uid"]) and x["cidr"] == ip)]
        if r.get("ips"):
            r["ips"] = []
            migrated += 1
        _add_domain_uid(r["uid"], r.get("domain", ""), _domain_ports(r))
    for c in data["components"]:
        _run(["pm", "disable-user", "--user", "0", c["component"]])
    for uid, w in data.get("whitelist", {}).items():
        _wl_apply(uid, as_list(w.get("ips")), as_list(w.get("domains")))
    log_action("restore ip=%d domains=%d comps=%d wl=%d migr=%d" % (
        applied, len(data["domain_rules"]), len(data["components"]),
        len(data.get("whitelist", {})), migrated))
    _save(data)
    return {"ok": True, "applied": applied, "migrated_domains": migrated}


def clear_all():
    data = _load()
    _remove_legacy(data)
    for r in data["ip_rules"]:
        _del_ip(r["uid"], r["cidr"])
    for r in data["domain_rules"]:
        _del_domain_uid(r["uid"], r.get("domain", ""), _domain_ports(r))
    for uid in list(data.get("whitelist", {}).keys()):
        _wl_clear(uid)
    for c in data["components"]:
        _run(["pm", "enable", "--user", "0", c["component"]])
    _save({"ip_rules": [], "domain_rules": [], "components": [], "whitelist": {}})
    log_action("clear_all")
    return {"ok": True}


def list_rules():
    data = _load()
    return data


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "list"
    if cmd == "apply":
        sel_path = sys.argv[2] if len(sys.argv) > 2 else SELECTION
        real = os.path.realpath(sel_path)
        if not real.startswith(os.path.realpath(WORK) + os.sep):
            out = {"ok": False, "error": "недопустимый путь"}
        else:
            out = apply_selection(real)
    elif cmd == "restore":
        out = restore()
    elif cmd == "suspend":
        out = suspend()
    elif cmd == "resume":
        out = resume()
    elif cmd == "status":
        out = status()
    elif cmd == "clear":
        out = clear_all()
    elif cmd == "remove_ip":
        out = (remove_ip(sys.argv[2], sys.argv[3]) if len(sys.argv) > 3
               else {"ok": False, "error": "нет аргументов"})
    elif cmd == "add_domain":
        if len(sys.argv) > 3 and len(sys.argv) <= 6:
            src_arg = sys.argv[4] if len(sys.argv) > 4 else None
            if src_arg == "-":
                src_arg = None
            ports_arg = sys.argv[5] if len(sys.argv) > 5 else None
            out = add_domain(sys.argv[2], sys.argv[3], src_arg, ports_arg)
        else:
            out = {"ok": False, "error": "нет аргументов или лишние аргументы"}
    elif cmd == "remove_domain":
        if len(sys.argv) > 3 and len(sys.argv) <= 5:
            src_arg = sys.argv[4] if len(sys.argv) > 4 else None
            if src_arg == "-":
                src_arg = None
            out = remove_domain(sys.argv[2], sys.argv[3], src_arg)
        else:
            out = {"ok": False, "error": "нет аргументов или лишние аргументы"}
    elif cmd == "remove_whitelist":
        out = (remove_whitelist(sys.argv[2]) if len(sys.argv) > 2
               else {"ok": False, "error": "нет аргументов"})
    else:
        out = list_rules()
    print(json.dumps(out, ensure_ascii=False))
