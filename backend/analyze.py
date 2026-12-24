import struct
import socket
import os
import sys
import json

from common import WORK

SS_LOG = os.path.join(WORK, "ss.log")
PCAP = os.path.join(WORK, "raw.pcap")

# ---------- Классификатор ----------
BAD = ["ads", "advert", "adservice", "analytics", "telemetry", "tracker",
       "tracking", "metrics", "crash", "sentry", "appsflyer", "adjust",
       "amplitude", "mixpanel", "doubleclick", "googlesyndication",
       "google-analytics", "app-measurement", "scorecard", "branch.io",
       "bugsnag", "newrelic", "datadog", "segment.io", "chartbeat",
       "adcolony", "applovin", "unityads", "vungle", "ironsource",
       "mopub", "inmobi", "facebook.com/tr", "graph.facebook"]

CRITICAL = ["auth", "login", "oauth", "accounts.google", "signin",
            "pay", "payment", "checkout", "billing", "purchase",
            "push", "fcm", "mtalk", "gcm", "firebaseinstallations",
            "api", "graphql"]

SECONDARY = ["config", "settings", "update", "upgrade", "cdn", "static",
             "assets", "img", "image", "media", "fonts"]


def classify(host):
    h = (host or "").lower()
    if any(k in h for k in CRITICAL):
        return "Нужен приложению", "Через этот адрес работают вход, оплата, push или основной API. Блокировка может сломать приложение."
    if any(k in h for k in BAD):
        return "Можно блокировать", "Реклама или аналитика. Обычно не влияет на основные функции."
    if any(k in h for k in SECONDARY):
        return "Неизвестный хост", "Служебный или статический адрес. Не всегда ясно, нужен ли он приложению."
    return "Неизвестный хост", "Сайт не опознан. После блокировки проверьте, работает ли приложение."


# ---------- Разбор имён ----------
def _read_name(data, off):
    parts = []
    jumped = False
    start = off
    for _ in range(128):
        if off >= len(data):
            break
        length = data[off]
        if length == 0:
            off += 1
            return ".".join(parts), (start if jumped else off)
        if length & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[off + 1]
            if not jumped:
                start = off + 2
            jumped = True
            off = ptr
            continue
        parts.append(data[off + 1:off + 1 + length].decode("latin1", "ignore"))
        off += 1 + length
    return ".".join(parts), (start if jumped else off)


def parse_dns(data):
    """Возвращает (qname, [(ip, name), ...]) из DNS-сообщения."""
    try:
        if len(data) < 12:
            return None, []
        qd, an = struct.unpack(">HH", data[4:8])
        off = 12
        qname = None
        for _ in range(qd):
            name, off = _read_name(data, off)
            if qname is None:
                qname = name
            if off + 4 > len(data):
                return qname, []
            off += 4
        ips = []
        for _ in range(an):
            name, off = _read_name(data, off)
            if off + 10 > len(data):
                break
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            off += 10
            rdata = data[off:off + rdlen]
            label = name or qname
            if rtype == 1 and rdlen == 4:
                ips.append((socket.inet_ntoa(rdata), label))
            elif rtype == 28 and rdlen == 16:
                ips.append((socket.inet_ntop(socket.AF_INET6, rdata), label))
            off += rdlen
        return qname, ips
    except Exception:
        return None, []


def get_sni(payload):
    try:
        if len(payload) < 6 or payload[0] != 0x16:
            return None
        pos = 5 + 1 + 3 + 2 + 32
        if pos >= len(payload):
            return None
        sid = payload[pos]
        pos += 1 + sid
        if pos + 2 > len(payload):
            return None
        cs = struct.unpack(">H", payload[pos:pos + 2])[0]
        pos += 2 + cs
        if pos + 1 > len(payload):
            return None
        cm = payload[pos]
        pos += 1 + cm
        if pos + 2 > len(payload):
            return None
        exts = struct.unpack(">H", payload[pos:pos + 2])[0]
        pos += 2
        end = pos + exts
        while pos + 4 <= end:
            etype = struct.unpack(">H", payload[pos:pos + 2])[0]
            elen = struct.unpack(">H", payload[pos + 2:pos + 4])[0]
            if etype == 0 and pos + 9 <= end:
                nlen = struct.unpack(">H", payload[pos + 7:pos + 9])[0]
                if pos + 9 + nlen <= end:
                    return payload[pos + 9:pos + 9 + nlen].decode("latin1", "ignore")
            pos += 4 + elen
    except Exception:
        pass
    return None


def norm_ip(ip):
    if not ip:
        return ip
    low = ip.lower()
    if low.startswith("::ffff:") and "." in ip:
        return ip[7:]
    # NAT64 well-known prefix 64:ff9b::/96 -> понятный IPv4
    if low.startswith("64:ff9b::"):
        try:
            packed = socket.inet_pton(socket.AF_INET6, low)
            if packed[:12] == b"\x00\x64\xff\x9b" + b"\x00" * 8:
                return ".".join(str(b) for b in packed[12:])
        except Exception:
            pass
    return ip


def is_ignored(ip):
    if not ip:
        return True
    if ip in ("0.0.0.0", "::", "*", ""):
        return True
    if ip.startswith("127.") or ip == "::1":
        return True
    if ip.startswith("169.254.") or ip.lower().startswith("fe80"):
        return True
    return False


def _target_ips():
    ips = set()
    if not os.path.exists(SS_LOG):
        return ips
    with open(SS_LOG, "r", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            # формат: <ts>\t<ss line>
            if "\t" in line:
                line = line.split("\t", 1)[1]
            parts = line.split()
            if len(parts) < 6:
                continue
            peer = parts[5]
            ip = peer.rsplit(":", 1)[0].strip("[]")
            ip = norm_ip(ip)
            if not is_ignored(ip):
                ips.add(ip)
    return ips


def _ip_packet(pkt, ip_start):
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


def build_report(uid):
    targets = _target_ips()
    counts = {}   # ip -> dict
    dns_map = {}  # ip -> name (из ответов DNS)
    sni_map = {}  # ip -> name (из TLS)
    dns_pairs = {}  # ip -> set(names) для доменов

    if os.path.exists(PCAP):
        with open(PCAP, "rb") as f:
            f.read(24)
            while True:
                hdr = f.read(16)
                if len(hdr) < 16:
                    break
                ts, tus, incl, orig = struct.unpack("<IIII", hdr)
                pkt = f.read(incl)
                if len(pkt) < 40:
                    continue
                ip_start = -1
                for off in (14, 16, 20):
                    if off < len(pkt) and (pkt[off] >> 4) in (4, 6):
                        ip_start = off
                        break
                if ip_start < 0:
                    continue
                parsed = _ip_packet(pkt, ip_start)
                if not parsed:
                    continue
                src, dst, proto, payload_off = parsed
                src = norm_ip(src)
                dst = norm_ip(dst)
                payload = pkt[payload_off:]
                ptime = ts + tus / 1e6

                sport = dport = 0
                l4 = payload_off
                if proto == 6 and len(pkt) >= l4 + 20:
                    ihl = (pkt[l4] >> 4) * 4
                    sport, dport = struct.unpack(">HH", pkt[l4:l4 + 4])
                    payload = pkt[l4 + ihl:]
                elif proto == 17 and len(pkt) >= l4 + 8:
                    sport, dport = struct.unpack(">HH", pkt[l4:l4 + 4])
                    payload = pkt[l4 + 8:]

                is_dns = proto == 17 and (sport == 53 or dport == 53)
                if is_dns:
                    _, answers = parse_dns(payload)
                    for ip, name in answers:
                        if is_ignored(ip):
                            continue
                        if name:
                            dns_map[ip] = name
                            dns_pairs.setdefault(ip, set()).add(name)

                rel = None
                if src in targets:
                    rel = src
                elif dst in targets:
                    rel = dst
                if rel and is_ignored(rel):
                    rel = None

                # DNS-транзакция, принадлежащая приложению: сервер в targets
                if is_dns and (src in targets or dst in targets):
                    for ip, name in parse_dns(payload)[1]:
                        if is_ignored(ip) or not name:
                            continue
                        dns_map[ip] = name
                        ent = counts.setdefault(ip, {"n": 0, "first": ptime, "last": ptime, "proto": set()})
                        ent["n"] += 1
                        ent["proto"].add("DNS")
                        ent["last"] = ptime

                if rel:
                    ent = counts.setdefault(rel, {"n": 0, "first": ptime, "last": ptime, "proto": set()})
                    ent["n"] += 1
                    ent["first"] = min(ent["first"], ptime)
                    ent["last"] = max(ent["last"], ptime)
                    if proto == 6:
                        ent["proto"].add("TCP")
                        if dport == 443 or sport == 443:
                            sni = get_sni(payload)
                            if sni:
                                sni_map[rel] = sni
                                dns_pairs.setdefault(rel, set()).add(sni)
                    elif proto == 17:
                        if is_dns:
                            ent["proto"].add("DNS")
                        else:
                            ent["proto"].add("UDP")

    # Группировка по имени хоста
    by_host = {}
    for ip, info in counts.items():
        name = sni_map.get(ip) or dns_map.get(ip) or ip
        entry = by_host.get(name)
        if not entry:
            entry = {
                "host": name,
                "ips": [],
                "count": 0,
                "protocols": set(),
                "first": info["first"],
                "last": info["last"],
                "source": "sni" if ip in sni_map else ("dns" if ip in dns_map else "ip"),
            }
            by_host[name] = entry
        if ip not in entry["ips"]:
            entry["ips"].append(ip)
        entry["count"] += info["n"]
        entry["protocols"].update(info["proto"])
        entry["first"] = min(entry["first"], info["first"])
        entry["last"] = max(entry["last"], info["last"])

    report = []
    for name, e in by_host.items():
        rec, reason = classify(name)
        report.append({
            "host": name,
            "ips": e["ips"],
            "count": e["count"],
            "protocols": sorted(e["protocols"]),
            "first": e["first"],
            "last": e["last"],
            "source": e["source"],
            "recommendation": rec,
            "reason": reason,
        })
    report.sort(key=lambda x: x["count"], reverse=True)

    meta = {
        "target_ips": len(targets),
        "packets_parsed": sum(v["n"] for v in counts.values()),
        "complete": len(targets) > 0,
    }
    return {"hosts": report, "meta": meta}


if __name__ == "__main__":
    uid = sys.argv[1] if len(sys.argv) > 1 else "0"
    print(json.dumps(build_report(uid), ensure_ascii=False))
