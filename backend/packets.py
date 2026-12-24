"""Разбор пакетов активного захвата для выбранного соединения.

Читает pcap-файлы в runtime, находит пакеты нужного хоста и пытается
расшифровать всё, что не зашифровано: DNS, TLS ClientHello, HTTP, TCP-флаги,
QUIC-заголовки. Шифрованное содержимое показывается как размер/превью.
"""
import json
import os
import socket
import struct
import sys
import time

from analyze import norm_ip, is_ignored, get_sni, parse_dns
from common import valid_host
import hunt

TCP_FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
             (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")]
TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
                0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ",
                b"PATCH ", b"CONNECT ", b"TRACE ")
MAX_PACKETS = 160


def _host_ips(host, ips):
    out = []
    for x in ips or []:
        v = norm_ip(str(x).strip())
        if v and not is_ignored(v):
            out.append(v)
    if not out:
        try:
            for _, _, _, _, sa in socket.getaddrinfo(host, None):
                v = norm_ip(sa[0])
                if v and not is_ignored(v) and v not in out:
                    out.append(v)
        except Exception:
            pass
    return out


def _flags(v):
    return ",".join(name for bit, name in TCP_FLAGS if v & bit) or "—"


def _ascii_preview(data, limit=180):
    out = []
    for b in data[:limit]:
        c = chr(b)
        out.append(c if 32 <= b < 127 or c in "\r\n\t" else ".")
    return "".join(out).replace("\r", "\\r").replace("\n", "\\n")


def _tls_client(payload):
    """Клиентский hello: версия, SNI, ALPN, число шифров."""
    info = {}
    try:
        if len(payload) < 11 or payload[0] != 0x16:
            return info
        rec_ver = struct.unpack(">H", payload[1:3])[0]
        info["record_version"] = TLS_VERSIONS.get(rec_ver, hex(rec_ver))
        if payload[5] != 1:
            return info
        pos = 9
        if pos + 2 > len(payload):
            return info
        cv = struct.unpack(">H", payload[pos:pos + 2])[0]
        info["client_version"] = TLS_VERSIONS.get(cv, hex(cv))
        pos += 2 + 32
        sid = payload[pos] if pos < len(payload) else 0
        pos += 1 + sid
        if pos + 2 > len(payload):
            return info
        cs = struct.unpack(">H", payload[pos:pos + 2])[0]
        info["cipher_count"] = cs // 2
        pos += 2 + cs
        if pos + 1 > len(payload):
            return info
        cm = payload[pos]
        pos += 1 + cm
        if pos + 2 > len(payload):
            return info
        exts = struct.unpack(">H", payload[pos:pos + 2])[0]
        pos += 2
        end = min(len(payload), pos + exts)
        while pos + 4 <= end:
            etype = struct.unpack(">H", payload[pos:pos + 2])[0]
            elen = struct.unpack(">H", payload[pos + 2:pos + 4])[0]
            body = payload[pos + 4:pos + 4 + elen]
            if etype == 0 and len(body) >= 5:
                nlen = struct.unpack(">H", body[3:5])[0]
                info["sni"] = body[5:5 + nlen].decode("latin1", "ignore")
            elif etype == 16 and len(body) >= 2:
                alpn = []
                p = 2
                while p < len(body):
                    ln = body[p]
                    alpn.append(body[p + 1:p + 1 + ln].decode("latin1", "ignore"))
                    p += 1 + ln
                if alpn:
                    info["alpn"] = alpn
            pos += 4 + elen
    except Exception:
        pass
    return info


def _http(payload):
    info = {}
    try:
        if not payload.startswith(HTTP_METHODS):
            return info
        head = payload[:4096].split(b"\r\n\r\n", 1)[0]
        lines = head.split(b"\r\n")
        first = lines[0].decode("latin1", "ignore")
        parts = first.split()
        if len(parts) >= 2:
            info["method"] = parts[0]
            info["path"] = parts[1]
        for ln in lines[1:]:
            low = ln.lower()
            if low.startswith(b"host:"):
                info["host"] = ln.split(b":", 1)[1].strip().decode("latin1", "ignore")
            elif low.startswith(b"user-agent:"):
                info["user_agent"] = ln.split(b":", 1)[1].strip().decode("latin1", "ignore")[:160]
            elif low.startswith(b"content-type:"):
                info["content_type"] = ln.split(b":", 1)[1].strip().decode("latin1", "ignore")
    except Exception:
        pass
    return info


def _dns_info(payload):
    info = {}
    try:
        if len(payload) < 12:
            return info
        qname, answers = parse_dns(payload)
        info["qname"] = qname or ""
        info["answers"] = [ip for ip, _ in answers][:8]
    except Exception:
        pass
    return info


def _quic(payload):
    info = {}
    try:
        if len(payload) >= 6 and payload[0] & 0x80:
            ver = struct.unpack(">I", payload[1:5])[0]
            info["quic_version"] = "%08x" % ver
    except Exception:
        pass
    return info


def _parse_packet(pkt, ip_start, now):
    cut = hunt._cut(pkt, ip_start)
    if not cut:
        return None
    src, dst, proto, poff = cut
    ver = pkt[ip_start] >> 4
    ttl = None
    if ver == 4 and ip_start + 9 <= len(pkt):
        ttl = pkt[ip_start + 8]
    payload = pkt[poff:]
    sport = dport = 0
    tcp_flags = 0
    if proto == 6 and len(pkt) >= poff + 20:
        ihl = (pkt[poff] >> 4) * 4
        sport, dport = struct.unpack(">HH", pkt[poff:poff + 4])
        tcp_flags = pkt[poff + 13]
        payload = pkt[poff + ihl:]
    elif proto == 17 and len(pkt) >= poff + 8:
        sport, dport = struct.unpack(">HH", pkt[poff:poff + 4])
        payload = pkt[poff + 8:]
    name = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(proto, str(proto))
    p = {"ts": round(now, 3), "src": src, "dst": dst, "proto": name,
         "sport": sport, "dport": dport, "size": len(pkt),
         "ttl": ttl, "flags": _flags(tcp_flags) if proto == 6 else "",
         "payload_size": len(payload)}
    hints = []
    if proto == 6:
        if tcp_flags & 0x02:
            hints.append("TCP SYN — попытка установить соединение")
        if tcp_flags & 0x01:
            hints.append("TCP FIN — соединение закрывается")
        if tcp_flags & 0x04:
            hints.append("TCP RST — соединение сброшено")
    if proto == 17 and (sport == 53 or dport == 53):
        info = _dns_info(payload)
        if info.get("qname"):
            p["dns"] = info
            hints.append("DNS-запрос: %s" % info["qname"])
    if proto == 6 and (dport == 443 or sport == 443):
        t = _tls_client(payload)
        if t:
            p["tls"] = t
            if t.get("sni"):
                hints.append("TLS ClientHello: %s" % t["sni"])
            if t.get("client_version"):
                hints.append("Клиент предлагает %s" % t["client_version"])
    if proto == 6 and (dport == 80 or sport == 80):
        h = _http(payload)
        if h:
            p["http"] = h
            hints.append("HTTP: %s %s" % (h.get("method", ""), h.get("path", "")))
    if proto == 17 and (dport == 443 or sport == 443):
        q = _quic(payload)
        p["quic"] = q or {"encrypted": True}
        hints.append("QUIC/HTTP3 — содержимое зашифровано")
    if payload:
        p["preview"] = _ascii_preview(payload)
        p["hex"] = payload[:96].hex(" ")
    p["hints"] = hints
    return p


def inspect(host, ips, seconds=180):
    host_in = str(host or "").strip()
    if not host_in:
        return {"ok": False, "error": "пустой хост"}
    targets = set(_host_ips(host_in, ips))
    if not targets:
        return {"ok": False, "error": "не удалось определить IP хоста"}
    now = time.time()
    since = now - max(20, min(900, int(seconds or 180)))
    packets = []
    truncated = False
    seen = 0
    for path in hunt._pcap_files():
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
                if t < since:
                    continue
                ip_start = -1
                for off in (14, 16, 20):
                    if off < len(pkt) and (pkt[off] >> 4) in (4, 6):
                        ip_start = off
                        break
                if ip_start < 0:
                    continue
                p = _parse_packet(pkt, ip_start, t)
                if not p:
                    continue
                matched = p["src"] in targets or p["dst"] in targets
                if not matched:
                    # домен мог быть виден в SNI/HTTP/DNS даже для другого IP
                    low = host_in.lower().lstrip("*.")
                    text = ""
                    if p.get("tls"):
                        text = str(p["tls"].get("sni", ""))
                    elif p.get("http"):
                        text = str(p["http"].get("host", ""))
                    elif p.get("dns"):
                        text = str(p["dns"].get("qname", ""))
                    text = text.lower().lstrip("*.")
                    matched = bool(text and (text == low or text.endswith("." + low)))
                if not matched:
                    continue
                seen += 1
                if len(packets) < MAX_PACKETS:
                    packets.append(p)
                else:
                    truncated = True
    packets.sort(key=lambda x: x["ts"])
    ports = {}
    protos = {}
    for p in packets:
        protos[p["proto"]] = protos.get(p["proto"], 0) + 1
        key = str(p["dport"] if p["dst"] in targets else p["sport"])
        ports[key] = ports.get(key, 0) + 1
    analysis = []
    if packets:
        analysis.append("Пакетов: %d%s" % (len(packets), " (показаны последние)" if truncated else ""))
        analysis.append("Протоколы: " + ", ".join("%s %d" % (k, v) for k, v in
                                                   sorted(protos.items())))
        analysis.append("Порты назначения: " + ", ".join(
            "%s — %d" % (k, v) for k, v in sorted(ports.items(), key=lambda x: -x[1])[:6]))
        sni = sorted({p.get("tls", {}).get("sni") for p in packets if p.get("tls")})
        sni = [x for x in sni if x]
        if sni:
            analysis.append("TLS-домены: " + ", ".join(sni[:6]))
        http_hosts = sorted({p.get("http", {}).get("host") for p in packets if p.get("http")})
        http_hosts = [x for x in http_hosts if x]
        if http_hosts:
            analysis.append("HTTP-хосты: " + ", ".join(http_hosts[:6]))
        dns_names = sorted({p.get("dns", {}).get("qname") for p in packets if p.get("dns")})
        dns_names = [x for x in dns_names if x]
        if dns_names:
            analysis.append("DNS-имена: " + ", ".join(dns_names[:8]))
        if any(p.get("quic") for p in packets):
            analysis.append("Обнаружен QUIC/HTTP3: содержимое зашифровано, виден только IP и порт")
    else:
        analysis.append("Свежих пакетов для этого соединения не найдено. "
                        "Откройте приложение и повторите разбор.")
    hints = [
        "TLS/QUIC не показывают содержимое без ключей. Домен виден в SNI (TLS) или в DNS-запросе.",
        "HTTP без шифрования виден целиком: метод, путь, Host, User-Agent.",
        "TCP SYN/FIN/RST показывают этапы соединения; размеры пакетов — объём обмена.",
        "Если сменился CDN-адрес, старые пакеты могут не совпасть с текущим IP.",
    ]
    return {"ok": True, "host": host_in, "ips": sorted(targets),
            "window": int(now - since), "count": len(packets),
            "truncated": truncated, "analysis": analysis, "hints": hints,
            "packets": packets}


def main():
    host = sys.argv[2] if len(sys.argv) > 2 else ""
    ips = [x for x in (sys.argv[3].split(",") if len(sys.argv) > 3 else []) if x]
    seconds = 180
    if len(sys.argv) > 4:
        try:
            seconds = int(sys.argv[4])
        except Exception:
            pass
    print(json.dumps(inspect(host, ips, seconds), ensure_ascii=False))


if __name__ == "__main__":
    main()
