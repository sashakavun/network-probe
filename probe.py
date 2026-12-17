#!/usr/bin/env python3
"""Read-only anonymous DNS/TCP/TLS/HTTP measurements. Never emit target addresses."""
import concurrent.futures as cf
import datetime as dt
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time

RESOLVERS = {"system": None, "cloudflare": "1.1.1.1", "google": "8.8.8.8", "quad9": "9.9.9.9"}
TIMEOUT = 4
HOST_RE = re.compile(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$")
STATUS_RE = re.compile(r"status:\s*([A-Z]+)")
FLAGS_RE = re.compile(r";; flags:\s*([^;]+);")
DNS_CODES = {"NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR", "NOTIMP"}

def elapsed(start):
    return round((time.monotonic() - start) * 1000)

def timestamp():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def classify(exc):
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "certificate_invalid"
    if isinstance(exc, ssl.SSLError):
        return "tls_error"
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return "timeout"
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, ConnectionResetError):
        return "reset"
    if isinstance(exc, socket.gaierror):
        return "resolution_error"
    if isinstance(exc, OSError):
        if exc.errno in (101, 113, 97, 99):
            return "route_unavailable"
        return "io_error"
    if isinstance(exc, http.client.HTTPException):
        return "http_protocol_error"
    return "internal_error"

def query(host, kind, server=None, authoritative=False):
    """Return sanitized metadata and an internal-only answer set."""
    start = time.monotonic()
    try:
        args = ["dig", "+time=2", "+tries=1", "+noall", "+comments", "+answer", "+stats"]
        if authoritative:
            args.append("+norecurse")
        if server:
            args.append("@" + server)
        args.extend([host, kind])
        result = subprocess.run(args, capture_output=True, text=True, timeout=5, check=False)
        out = result.stdout
        m = STATUS_RE.search(out)
        flags = FLAGS_RE.search(out)
        aa = bool(flags and "aa" in flags.group(1).split())
        vals, ttls, aliases = set(), [], 0
        for line in out.splitlines():
            if not line or line.startswith(";"):
                continue
            fields = line.split()
            if len(fields) < 5 or fields[2] != "IN":
                continue
            if fields[3] == "CNAME":
                aliases += 1
            if fields[3] != kind:
                continue
            value = fields[4]
            if kind in ("A", "AAAA"):
                try:
                    ip = ipaddress.ip_address(value)
                    if ip.version != (4 if kind == "A" else 6):
                        continue
                    value = str(ip)
                except ValueError:
                    continue
            elif kind == "NS" and not HOST_RE.fullmatch(value):
                continue
            vals.add(value)
            if fields[1].isdigit():
                ttls.append(int(fields[1]))
        code = m.group(1) if m else None
        if code not in DNS_CODES:
            status = "dns_no_response" if code is None else "dns_other_rcode"
        elif authoritative and not aa and code == "NOERROR":
            status = "non_authoritative"
        elif code == "NOERROR":
            status = "ok" if vals else "nodata"
        else:
            status = code.lower()
        public = {"status": status, "ms": elapsed(start), "count": len(vals),
                  "ttl_min_s": min(ttls) if ttls else None, "cname_count": aliases}
        if authoritative:
            public["authoritative"] = aa
        return public, vals
    except Exception as exc:
        return {"status": classify(exc), "ms": elapsed(start), "count": 0,
                "ttl_min_s": None, "cname_count": 0}, set()

def authoritative_queries(host):
    """Discover the nearest NS delegation; query up to two authorities without recursion."""
    labels = host.rstrip(".").split(".")
    ns = set()
    for i in range(len(labels) - 1):
        info, values = query(".".join(labels[i:]), "NS")
        if info["status"] == "ok" and values:
            ns = values
            break
    if not ns:
        return {"status": "ns_discovery_failed", "servers_tested": 0, "answers": {}}
    servers = sorted(ns)[:2]
    with cf.ThreadPoolExecutor(max_workers=4) as pool:
        tasks = {(i, kind): pool.submit(query, host, kind, server, True)
                 for i, server in enumerate(servers) for kind in ("A", "AAAA")}
        data = {str(i + 1): {kind: tasks[i, kind].result()[0] for kind in ("A", "AAAA")}
                for i in range(len(servers))}
    return {"status": "tested", "servers_tested": len(servers), "answers": data}

def transport(host, address, source, family):
    """Connect to a fixed address, preserving TLS SNI and HTTP Host. No redirects/auth."""
    report = {"source": source, "family": family, "tcp": "not_tested",
              "tls": "not_tested", "http": "not_tested", "http_status": None,
              "tcp_ms": None, "tls_ms": None, "http_ms": None, "total_ms": None}
    total = time.monotonic()
    raw = secure = None
    stage = "tcp"
    start = total
    try:
        raw = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_STREAM)
        raw.settimeout(TIMEOUT)
        raw.connect((address, 443) if family == 4 else (address, 443, 0, 0))
        report["tcp"], report["tcp_ms"] = "ok", elapsed(start)
        stage, start = "tls", time.monotonic()
        secure = ssl.create_default_context().wrap_socket(raw, server_hostname=host.rstrip("."))
        secure.settimeout(TIMEOUT)
        report["tls"], report["tls_ms"] = "ok", elapsed(start)
        stage, start = "http", time.monotonic()
        request = ("GET / HTTP/1.1\r\nHost: " + host.rstrip(".") +
                   "\r\nUser-Agent: network-probe/1\r\nAccept: */*\r\nConnection: close\r\n\r\n")
        secure.sendall(request.encode("ascii"))
        response = http.client.HTTPResponse(secure)
        response.begin()
        report["http"], report["http_ms"] = "response", elapsed(start)
        report["http_status"] = response.status
        response.close()
    except Exception as exc:
        report[stage] = classify(exc)
        report[stage + "_ms"] = elapsed(start)
    finally:
        if secure:
            secure.close()
        if raw:
            raw.close()
        report["total_ms"] = elapsed(total)
    return report

def probe(label, host):
    start = time.monotonic()
    out = {"target": label, "status": "tested"}
    if not host or not HOST_RE.fullmatch(host):
        return {"target": label, "status": "missing_or_invalid_secret"}
    with cf.ThreadPoolExecutor(max_workers=9) as pool:
        tasks = {(name, kind): pool.submit(query, host, kind, server)
                 for name, server in RESOLVERS.items() for kind in ("A", "AAAA")}
        authority = pool.submit(authoritative_queries, host)
        replies = {key: fut.result() for key, fut in tasks.items()}
        out["dns"] = {name: {kind: replies[name, kind][0] for kind in ("A", "AAAA")}
                      for name in RESOLVERS}
        out["agreement"] = {}
        selected = []
        for kind, family in (("A", 4), ("AAAA", 6)):
            base = replies["system", kind][1]
            alt = set().union(*(replies[name, kind][1] for name in RESOLVERS if name != "system"))
            # Never publish addresses or hashes. Test at most two system and two alternate addresses.
            chosen_base = sorted(base)[:2]
            chosen_alt = sorted(alt - base)[:2]
            selected.extend((address, "system_dns", family) for address in chosen_base)
            selected.extend((address, "alternate_dns", family) for address in chosen_alt)
            out["agreement"][kind] = {
                name: (replies[name, kind][1] == base
                       if replies[name, kind][0]["status"] in ("ok", "nodata")
                       and replies["system", kind][0]["status"] in ("ok", "nodata") else None)
                for name in RESOLVERS if name != "system"}
        futures = [pool.submit(transport, host, *item) for item in selected]
        out["transport"] = [f.result() for f in futures]
        out["authoritative_dns"] = authority.result()
    out["total_ms"] = elapsed(start)
    return out

def safe_probe(label, host):
    try:
        return probe(label, host)
    except Exception:
        return {"target": label, "status": "internal_error"}

def main():
    targets = {"target_a": os.environ.get("TARGET_A", ""),
               "target_b": os.environ.get("TARGET_B", ""),
               "target_c": os.environ.get("TARGET_C", ""),
               "control": "example.com"}
    record = {"schema": 1, "timestamp": timestamp(), "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
              "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "1")}
    with cf.ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {label: pool.submit(safe_probe, label, host.strip()) for label, host in targets.items()}
        record["targets"] = [jobs[label].result() for label in targets]
    record["completed_at"] = timestamp()
    line = json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    # Defense in depth: no literal configured host, endpoint IP, certificate or raw response.
    if any(host and host.lower() in line.lower() for label, host in targets.items() if label != "control"):
        print("probe_output_rejected", file=sys.stderr)
        return 2
    with open(sys.argv[1], "w", encoding="utf-8") as handle:
        handle.write(line + "\n")
    print("probe_record_created")
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        print("probe_internal_failure", file=sys.stderr)
        sys.exit(1)
