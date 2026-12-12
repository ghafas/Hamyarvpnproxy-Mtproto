#!/usr/bin/env python3
"""Collect public MTProto links and track TCP reachability history."""
from __future__ import annotations
import concurrent.futures, hashlib, html, json, re, socket, time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse
import requests

ROOT=Path(__file__).resolve().parent
CONFIG=json.loads((ROOT/"config.json").read_text(encoding="utf-8"))
OUT=ROOT/"data"; OUT.mkdir(exist_ok=True)
SESSION=requests.Session()
SESSION.headers.update({"User-Agent":"Mozilla/5.0 (compatible; HamyarMTProtoMonitor/2.0)"})

def parse_proxy(raw:str):
    raw=html.unescape(unquote(raw)).replace("&amp;","&").rstrip(").,;]}'\"")
    if not (raw.startswith("tg://proxy?") or raw.startswith("https://t.me/proxy?")): return None
    q=parse_qs(urlparse(raw).query)
    server=(q.get("server") or [""])[0].strip(); secret=(q.get("secret") or [""])[0]
    try: port=int((q.get("port") or [""])[0])
    except (TypeError,ValueError): return None
    if not server or not 1<=port<=65535 or not re.fullmatch(r"[0-9a-fA-F]{32,}",secret or "") or len(secret)%2: return None
    return {"server":server,"port":port,"secret":secret.lower()}

def proxy_id(p):
    raw=f'{p["server"].lower()}:{p["port"]}:{p["secret"]}'.encode()
    return hashlib.sha256(raw).hexdigest()[:20]

def collect():
    found={}; stats=[]
    pattern=re.compile(r'(?:tg://proxy\?[^\s"\'<>]+|https://t\.me/proxy\?[^\s"\'<>]+)',re.I)
    for channel in CONFIG["telegram_channels"]:
        count=0
        try:
            r=SESSION.get(f"https://t.me/s/{channel}",timeout=18); r.raise_for_status()
            for match in pattern.findall(r.text):
                p=parse_proxy(match)
                if not p: continue
                k=proxy_id(p)
                if k not in found: found[k]={**p,"id":k,"sources":[channel]}
                elif channel not in found[k]["sources"]: found[k]["sources"].append(channel)
                count+=1
        except requests.RequestException as exc:
            print(f"[WARN] @{channel}: {type(exc).__name__}")
        stats.append({"channel":channel,"found":count})
        time.sleep(.35)
    return list(found.values()),stats

def tcp_check(p):
    start=time.perf_counter()
    try:
        with socket.create_connection((p["server"],p["port"]),timeout=CONFIG["connect_timeout_seconds"]): pass
        return {"tcp_ok":True,"latency_ms":round((time.perf_counter()-start)*1000)}
    except (OSError,TimeoutError): return {"tcp_ok":False,"latency_ms":None}

def check_sites():
    out=[]
    for site in CONFIG["iranian_sites"]:
        start=time.perf_counter()
        try:
            r=SESSION.get(site["url"],timeout=10,allow_redirects=True,stream=True)
            out.append({"name":site["name"],"url":site["url"],"ok":r.status_code<500,"status_code":r.status_code,"latency_ms":round((time.perf_counter()-start)*1000)})
            r.close()
        except requests.RequestException as exc:
            out.append({"name":site["name"],"url":site["url"],"ok":False,"status_code":None,"latency_ms":None,"error":type(exc).__name__})
    return out

def main():
    now=datetime.now(timezone.utc); stamp=now.isoformat()
    proxies,channels=collect()
    workers=max(1,min(int(CONFIG["max_workers"]),80))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool: checks=list(pool.map(tcp_check,proxies))
    for p,c in zip(proxies,checks): p.update(c)
    history_path=OUT/"history.json"
    try: history=json.loads(history_path.read_text(encoding="utf-8"))
    except (OSError,ValueError): history={"proxies":{}}
    hist=history.setdefault("proxies",{})
    cutoff=now-timedelta(days=7)
    active=set()
    for p in proxies:
        k=p["id"]; active.add(k); entry=hist.setdefault(k,{"points":[],"first_seen":stamp})
        points=entry.setdefault("points",[])
        points.append({"at":stamp,"ok":p["tcp_ok"],"ms":p["latency_ms"]})
        entry["points"]=[x for x in points if datetime.fromisoformat(x["at"])>=cutoff]
        points=entry["points"]; good=sum(1 for x in points if x["ok"])
        p["uptime_7d"]=round(good/len(points)*100,1) if points else (100.0 if p["tcp_ok"] else 0.0)
        p["checks_7d"]=len(points); p["first_seen"]=entry["first_seen"]
    # Keep recently seen entries for seven days, including temporarily missing proxies.
    for k in list(hist):
        pts=hist[k].get("points",[])
        hist[k]["points"]=[x for x in pts if datetime.fromisoformat(x["at"])>=cutoff]
        if not hist[k]["points"]: del hist[k]
    proxies.sort(key=lambda p:(not p["tcp_ok"],-(p["uptime_7d"]),p["latency_ms"] if p["latency_ms"] is not None else 10**9))
    sites=check_sites()
    payload={"generated_at":stamp,"test_location":"GitHub-hosted runner (region varies; not Iran)","total":len(proxies),"tcp_alive":sum(bool(p["tcp_ok"]) for p in proxies),"proxies":proxies,"channels":channels,"method_note":"TCP connect only. Not a Telegram MTProto handshake, not a download-speed test, and not a test from Iranian mobile/fixed networks."}
    (OUT/"proxies.json").write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding="utf-8")
    (OUT/"iranian-sites.json").write_text(json.dumps({"generated_at":stamp,"test_location":payload["test_location"],"note":"Direct Runner-to-site checks only; unrelated to MTProto proxy quality.","sites":sites},ensure_ascii=False,indent=2),encoding="utf-8")
    (OUT/"history.json").write_text(json.dumps({"generated_at":stamp,"retention_days":7,"proxies":hist},ensure_ascii=False,separators=(",",":")),encoding="utf-8")
    print(f"Collected {len(proxies)} unique proxies; TCP reachable {payload['tcp_alive']}; sites checked {len(sites)}; history entries {len(hist)}.")
    print("Proxy secrets are never written to workflow logs.")

if __name__=="__main__": main()
