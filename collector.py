#!/usr/bin/env python3
"""Collect public Telegram MTProto links and run independent reachability checks."""
from __future__ import annotations

import concurrent.futures
import html
import json
import re
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import requests

ROOT = Path(__file__).resolve().parent
CONFIG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
OUT = ROOT / "data"
OUT.mkdir(exist_ok=True)
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "Mozilla/5.0 (compatible; HamyarMTProtoMonitor/1.0)"})


def parse_proxy(raw: str):
    raw = html.unescape(unquote(raw)).replace("&amp;", "&")
    raw = raw.rstrip(").,;]}'\"")
    if raw.startswith("tg://proxy?"):
        query = parse_qs(urlparse(raw).query)
        server = (query.get("server") or [""])[0]
        port = (query.get("port") or [""])[0]
        secret = (query.get("secret") or [""])[0]
    elif raw.startswith("https://t.me/proxy?"):
        query = parse_qs(urlparse(raw).query)
        server = (query.get("server") or [""])[0]
        port = (query.get("port") or [""])[0]
        secret = (query.get("secret") or [""])[0]
    else:
        return None
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        return None
    if not server or not (1 <= port_num <= 65535):
        return None
    if not re.fullmatch(r"[0-9a-fA-F]{32,}", secret or ""):
        return None
    if len(secret) % 2:
        return None
    return {"server": server.strip(), "port": port_num, "secret": secret.lower()}


def collect():
    found = {}
    channel_stats = []
    pattern = re.compile(r"(?:tg://proxy\?[^\s\"'<>]+|https://t\.me/proxy\?[^\s\"'<>]+)", re.I)
    for channel in CONFIG["telegram_channels"]:
        count = 0
        url = f"https://t.me/s/{channel}"
        try:
            response = SESSION.get(url, timeout=15)
            response.raise_for_status()
            for match in pattern.findall(response.text):
                item = parse_proxy(match)
                if not item:
                    continue
                key = f'{item["server"].lower()}:{item["port"]}:{item["secret"]}'
                if key not in found:
                    found[key] = {**item, "sources": [channel]}
                elif channel not in found[key]["sources"]:
                    found[key]["sources"].append(channel)
                count += 1
        except requests.RequestException as exc:
            print(f"[WARN] channel @{channel}: {type(exc).__name__}")
        channel_stats.append({"channel": channel, "found": count})
        time.sleep(0.4)
    return list(found.values()), channel_stats


def tcp_check(proxy):
    started = time.perf_counter()
    try:
        with socket.create_connection(
            (proxy["server"], proxy["port"]),
            timeout=CONFIG["connect_timeout_seconds"]
        ):
            elapsed = round((time.perf_counter() - started) * 1000)
        return {"tcp_ok": True, "latency_ms": elapsed}
    except (OSError, TimeoutError):
        return {"tcp_ok": False, "latency_ms": None}


def check_iranian_sites():
    results = []
    for site in CONFIG["iranian_sites"]:
        started = time.perf_counter()
        try:
            response = SESSION.get(site["url"], timeout=10, allow_redirects=True, stream=True)
            elapsed = round((time.perf_counter() - started) * 1000)
            results.append({
                "name": site["name"], "url": site["url"],
                "ok": response.status_code < 500,
                "status_code": response.status_code,
                "latency_ms": elapsed
            })
            response.close()
        except requests.RequestException as exc:
            results.append({
                "name": site["name"], "url": site["url"], "ok": False,
                "status_code": None, "latency_ms": None,
                "error": type(exc).__name__
            })
    return results


def main():
    proxies, channel_stats = collect()
    print(f"Collected {len(proxies)} unique syntactically valid MTProto proxies.")
    workers = max(1, min(int(CONFIG["max_workers"]), 80))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        checks = list(pool.map(tcp_check, proxies))
    for proxy, result in zip(proxies, checks):
        proxy.update(result)
    proxies.sort(key=lambda p: (not p["tcp_ok"], p["latency_ms"] or 10**9))
    sites = check_iranian_sites()
    now = datetime.now(timezone.utc).isoformat()
    payload = {
        "generated_at": now,
        "test_location": "GitHub-hosted runner (not Iran; region may vary)",
        "total": len(proxies),
        "tcp_alive": sum(1 for p in proxies if p["tcp_ok"]),
        "proxies": proxies,
        "channels": channel_stats,
        "method_note": "TCP connect only; not a Telegram MTProto handshake and not a test from Iran."
    }
    (OUT / "proxies.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    (OUT / "iranian-sites.json").write_text(json.dumps({
        "generated_at": now,
        "test_location": "GitHub-hosted runner (not Iran; region may vary)",
        "note": "Direct Runner-to-site checks; unrelated to MTProto proxy quality.",
        "sites": sites
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"TCP reachable: {payload['tcp_alive']} / {payload['total']}; Iranian site checks: {len(sites)}")
    # Never print proxy URLs or secrets to workflow logs.


if __name__ == "__main__":
    main()
