"""NET-029 probe Lambda: runs network probes from inside a VPC subnet.

Event: {"steps": [{"op": "dns", "name": "x.lab", "server": "10.91.0.2"},
                  {"op": "tcp", "host": "198.51.100.20", "port": 22},
                  {"op": "tls", "host": "198.51.100.20", "port": 443, "sni": "x.lab"},
                  {"op": "banner", "host": "198.51.100.20", "port": 22},
                  {"op": "http", "host": "198.51.100.20", "port": 80, "hostname": "x.lab"},
                  {"op": "sleep", "seconds": 30}]}
"""
import random, socket, ssl, struct, time


def _qname(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0"


def _read_name(buf, off):
    labels, jumped, end = [], False, None
    while True:
        n = buf[off]
        if n & 0xC0 == 0xC0:
            if not jumped:
                end = off + 2
            off = ((n & 0x3F) << 8) | buf[off + 1]
            jumped = True
            continue
        if n == 0:
            return ".".join(labels), (end if jumped else off + 1)
        labels.append(buf[off + 1: off + 1 + n].decode())
        off += 1 + n


def dns(name, server, qtype=1, timeout=3):
    qid = random.randint(0, 65535)
    pkt = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + _qname(name) + struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        s.sendto(pkt, (server, 53))
        buf, _ = s.recvfrom(4096)
    except socket.timeout:
        return {"result": "TIMEOUT"}
    finally:
        s.close()
    _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", buf[:12])
    off = 12
    for _ in range(qd):
        _, off = _read_name(buf, off)
        off += 4
    answers = []
    for _ in range(an):
        rname, off = _read_name(buf, off)
        rtype, _, ttl, rdlen = struct.unpack(">HHIH", buf[off: off + 10])
        off += 10
        rdata = buf[off: off + rdlen]
        if rtype == 1:
            answers.append({"name": rname, "type": "A", "ttl": ttl, "value": socket.inet_ntoa(rdata)})
        elif rtype == 5:
            answers.append({"name": rname, "type": "CNAME", "ttl": ttl, "value": _read_name(buf, off)[0]})
        off += rdlen
    rcode = flags & 0xF
    return {"result": {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(rcode, f"RCODE{rcode}"),
            "answers": answers, "ms": round((time.time() - t0) * 1000)}


def _connect(host, port, timeout):
    t0 = time.time()
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        return s, "OPEN", round((time.time() - t0) * 1000)
    except socket.timeout:
        return None, "TIMEOUT", round((time.time() - t0) * 1000)
    except ConnectionRefusedError:
        return None, "REFUSED (RST)", round((time.time() - t0) * 1000)
    except OSError as e:
        return None, f"ERROR {e.__class__.__name__}: {e}", round((time.time() - t0) * 1000)


def tcp(host, port, timeout=5):
    s, r, ms = _connect(host, port, timeout)
    if s:
        s.close()
    return {"result": r, "ms": ms}


def banner(host, port=22, timeout=6):
    s, r, ms = _connect(host, port, timeout)
    if not s:
        return {"result": r, "ms": ms}
    s.settimeout(timeout)
    try:
        data = s.recv(128)
        return {"result": "BANNER" if data else "CLOSED (FIN)", "banner": data.decode(errors="replace").strip()[:80], "ms": ms}
    except socket.timeout:
        return {"result": "OPEN, NO BANNER (timeout)", "ms": ms}
    except ConnectionResetError:
        return {"result": "RESET after connect", "ms": ms}
    finally:
        s.close()


def tls(host, port=443, sni=None, timeout=6, path="/"):
    s, r, ms = _connect(host, port, timeout)
    if not s:
        return {"result": r, "ms": ms}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.time()
    try:
        ss = ctx.wrap_socket(s, server_hostname=sni)
        ss.settimeout(timeout)
        out = {"result": "TLS OK", "version": ss.version(), "tcp_ms": ms, "tls_ms": round((time.time() - t0) * 1000)}
        try:
            ss.sendall(f"GET {path} HTTP/1.1\r\nHost: {sni or host}\r\nConnection: close\r\n\r\n".encode())
            data = ss.recv(256).decode(errors="replace")
            out["http"] = data.split("\r\n", 1)[0]
        except Exception as e:
            out["http"] = f"{e.__class__.__name__}"
        ss.close()
        return out
    except socket.timeout:
        return {"result": "TCP OK, TLS TIMEOUT (ClientHello dropped?)", "tcp_ms": ms}
    except ConnectionResetError:
        return {"result": "TCP OK, TLS RESET", "tcp_ms": ms}
    except ssl.SSLError as e:
        return {"result": f"TCP OK, TLS ALERT from server: {e.reason}", "tcp_ms": ms}
    except OSError as e:
        return {"result": f"TCP OK, TLS {e.__class__.__name__}: {e}", "tcp_ms": ms}


def http(host, port=80, hostname=None, timeout=6):
    s, r, ms = _connect(host, port, timeout)
    if not s:
        return {"result": r, "ms": ms}
    s.settimeout(timeout)
    try:
        s.sendall(f"GET / HTTP/1.1\r\nHost: {hostname or host}\r\nConnection: close\r\n\r\n".encode())
        data = s.recv(256).decode(errors="replace")
        return {"result": "HTTP " + (data.split("\r\n", 1)[0] or "<empty>"), "ms": ms}
    except socket.timeout:
        return {"result": "TCP OK, HTTP TIMEOUT (request dropped?)", "ms": ms}
    except ConnectionResetError:
        return {"result": "TCP OK, HTTP RESET", "ms": ms}
    finally:
        s.close()


def ssh(host, port=22, timeout=8):
    """Read the server ident, send ours, then wait for the server KEXINIT (needs client->server data to pass)."""
    s, r, ms = _connect(host, port, timeout)
    if not s:
        return {"result": r, "ms": ms}
    s.settimeout(timeout)
    try:
        b = s.recv(256)
        if not b:
            return {"result": "CLOSED before banner", "ms": ms}
        s.sendall(b"SSH-2.0-net029probe\r\n")
        k = s.recv(2048)
        return {"result": "SSH OK (KEXINIT received)" if k else "CLOSED after client ident",
                "banner": b.decode(errors="replace").strip()[:60], "kex_bytes": len(k), "ms": ms}
    except socket.timeout:
        return {"result": "BANNER ok, then TIMEOUT after client ident (client->server data dropped)", "ms": ms}
    except ConnectionResetError:
        return {"result": "RESET during SSH exchange", "ms": ms}
    finally:
        s.close()


def doh(host, name, sni=None, timeout=8):
    s, r, ms = _connect(host, 443, timeout)
    if not s:
        return {"result": r, "ms": ms}
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    try:
        ss = ctx.wrap_socket(s, server_hostname=sni); ss.settimeout(timeout)
        ss.sendall(f"GET /dns-query?name={name}&type=A HTTP/1.1\r\nHost: {sni}\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            c = ss.recv(4096)
            if not c:
                break
            data += c
        body = data.split(b"\r\n\r\n", 1)[-1].decode(errors="replace")
        import json, re
        m = re.search(r"\{.*\}", body, re.S)
        ans = [a["data"] for a in json.loads(m.group(0)).get("Answer", []) if a.get("type") == 1] if m else []
        return {"result": "DOH OK" if ans else "DOH no answer", "answers": [{"name": name, "type": "A", "ttl": 0, "value": a} for a in ans], "ms": ms}
    except socket.timeout:
        return {"result": "TCP OK, DOH TIMEOUT", "ms": ms}
    except Exception as e:
        return {"result": f"DOH {e.__class__.__name__}: {e}", "ms": ms}


def hold(host, sni, seconds=120, every=3, timeout=6):
    """Keep one HTTPS keep-alive connection and send a request every few seconds; report gaps/errors."""
    s, r, ms = _connect(host, 443, timeout)
    if not s:
        return {"result": r}
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    ss = ctx.wrap_socket(s, server_hostname=sni); ss.settimeout(timeout)
    t0, ok, events = time.time(), 0, []
    while time.time() - t0 < seconds:
        try:
            ss.sendall(f"HEAD / HTTP/1.1\r\nHost: {sni}\r\nConnection: keep-alive\r\n\r\n".encode())
            d = ss.recv(4096)
            if not d:
                events.append(f"{time.strftime('%H:%M:%S', time.gmtime())} server closed"); break
            ok += 1
        except Exception as e:
            events.append(f"{time.strftime('%H:%M:%S', time.gmtime())} {e.__class__.__name__}"); break
        time.sleep(every)
    ss.close()
    return {"result": "HELD" if not events else "BROKEN", "requests_ok": ok, "events": events,
            "duration_s": round(time.time() - t0)}


def watch(host, port, seconds, every=60, timeout=5):
    t0, last, log = time.time(), None, []
    while time.time() - t0 < seconds:
        r = tcp(host, port, timeout)["result"]
        if r != last:
            log.append(f"{time.strftime('%H:%M:%S', time.gmtime())} +{round(time.time()-t0)}s {r}")
            last = r
        time.sleep(every)
    return {"result": last, "transitions": log}


def handler(event, context):
    out = []
    for st in event.get("steps", []):
        op = st["op"]
        t = time.strftime("%H:%M:%S", time.gmtime())
        args = {k: v for k, v in st.items() if k != "op"}
        if op == "sleep":
            time.sleep(st["seconds"]); res = {"result": "slept"}
        else:
            res = {"dns": dns, "tcp": tcp, "tls": tls, "banner": banner, "http": http, "ssh": ssh, "doh": doh, "hold": hold, "watch": watch}[op](**args)
        out.append({"t": t, "op": op, "args": args, **res})
    import json as _json
    print("NET029RESULT " + (event.get("tag", "") or "-") + " " + _json.dumps(out))
    return out
