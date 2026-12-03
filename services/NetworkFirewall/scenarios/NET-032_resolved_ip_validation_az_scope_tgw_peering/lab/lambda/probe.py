"""NET-032 probe: resolve a name through the VPC Resolver, then open TLS connections per destination IP.

Event:
  {"action": "resolve", "name": "app.example.com"}
  {"action": "tls", "name": "app.example.com", "ips": [...], "n": 10, "timeout": 3}
Each TLS try is a new TCP connection (new source port, new flow). A try counts as OK only
when the server answers HTTP 200 after the TLS handshake with SNI = name.
"""
import socket
import ssl
import time


def _resolve(name):
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)}), None
    except Exception as exc:  # noqa: BLE001 - report any resolver error
        return [], f"{type(exc).__name__}: {exc}"


def handler(event, _context):
    name = event.get("name", "app.example.com")
    if event.get("noresolve"):
        ips, err = [], None  # connect to the given IPs without any DNS query from this client
    else:
        ips, err = _resolve(name)
    out = {"name": name, "resolved": ips, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if err:
        out["dns_error"] = err
    if event.get("action", "tls") == "resolve":
        return out

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    n, timeout = int(event.get("n", 10)), float(event.get("timeout", 3))
    results = {}
    for ip in event.get("ips") or ips:
        ok, errors = 0, []
        for _ in range(n):
            try:
                with socket.create_connection((ip, 443), timeout=timeout) as raw:
                    with ctx.wrap_socket(raw, server_hostname=name) as tls:
                        tls.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                        data = tls.recv(64)
                if data.startswith(b"HTTP/1.1 200"):
                    ok += 1
                else:
                    errors.append("unexpected-response")
            except Exception as exc:  # noqa: BLE001 - classify the failure
                errors.append(type(exc).__name__)
        results[ip] = {"ok": ok, "n": n, "errors": sorted(set(errors))}
    out["tls"] = results
    return out
