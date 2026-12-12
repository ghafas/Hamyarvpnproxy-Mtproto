#!/usr/bin/env python3
"""Collect public MTProto proxies, verify Telegram resPQ, and geolocate endpoints."""
from __future__ import annotations
import concurrent.futures, hashlib, html, ipaddress, json, re, socket, time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse, quote
import requests
from mtproxy_checker import CheckOptions, check_proxy

ROOT=Path(__file__).resolve().parent
CONFIG=json.loads((ROOT/"config.json").read_text(encoding="utf-8"))
OUT=ROOT/"data"; OUT.mkdir(exist_ok=True)
SESSION=requests.Session()
SESSION.headers.update({"User-Agent":"Mozilla/5.0 (compatible; HamyarMTProtoMonitor/3.0)"})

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
        except requests.RequestException as exc: print(f"[WARN] @{channel}: {type(exc).__name__}")
        stats.append({"channel":channel,"found":count}); time.sleep(.25)
    return list(found.values()),stats

def verify_mtproto(p):
    """Perform obfuscated2/FakeTLS handshake and validate Telegram resPQ nonce."""
    url=f'https://t.me/proxy?server={quote(p["server"],safe="")}&port={p["port"]}&secret={p["secret"]}'
    try:
        result=check_proxy(url,CheckOptions(connect_timeout=3.0,response_timeout=3.0))
        return {"mtproto_ok":bool(result.ok),"mtproto_rtt_ms":getattr(result,"rtt_ms",None),
                "mtproto_mode":getattr(result,"mode",None),"mtproto_dc":getattr(result,"dc",None),
                "mtproto_error":None if result.ok else getattr(result,"error_code","CHECK_FAILED")}
    except Exception as exc:
        return {"mtproto_ok":False,"mtproto_rtt_ms":None,"mtproto_mode":None,"mtproto_dc":None,"mtproto_error":type(exc).__name__}

def resolve_ip(host):
    try:
        ipaddress.ip_address(host); return host
    except ValueError: pass
    try: return socket.gethostbyname(host)
    except OSError: return None

def geolocate(proxies):
    ip_by_id={p["id"]:resolve_ip(p["server"]) for p in proxies}
    unique=list(dict.fromkeys(ip for ip in ip_by_id.values() if ip))
    geo={}
    # ip-api batch endpoint accepts up to 100 IPs per request.
    for start in range(0,len(unique),100):
        batch=unique[start:start+100]
        try:
            r=SESSION.post("http://ip-api.com/batch?fields=status,message,query,country,countryCode,hosting,proxy,mobile",
                           json=[{"query":ip} for ip in batch],timeout=18)
            r.raise_for_status()
            for item in r.json():
                if item.get("status")=="success":
                    geo[item["query"]]={"country":item.get("country"),"country_code":item.get("countryCode"),
                        "hosting":item.get("hosting"),"proxy_network":item.get("proxy"),"mobile_network":item.get("mobile")}
        except (requests.RequestException,ValueError) as exc: print(f"[WARN] geolocation: {type(exc).__name__}")
    for p in proxies:
        ip=ip_by_id.get(p["id"]); details=geo.get(ip,{})
        p["resolved_ip"]=ip
        p["country"]=details.get("country","نامشخص")
        p["country_code"]=details.get("country_code")
        p["hosting_network"]=details.get("hosting")
        p["proxy_network"]=details.get("proxy_network")
        p["mobile_network"]=details.get("mobile_network")
    return len(geo)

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
    workers=max(1,min(int(CONFIG["max_workers"]),30))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        tcp=list(pool.map(lambda p: tcp_check(p),proxies))
    for p,c in zip(proxies,tcp): p.update(c)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        checks=list(pool.map(verify_mtproto,proxies))
    for p,c in zip(proxies,checks): p.update(c)
    geo_count=geolocate(proxies)
    history_path=OUT/"history.json"
    try: history=json.loads(history_path.read_text(encoding="utf-8"))
    except (OSError,ValueError): history={"proxies":{}}
    hist=history.setdefault("proxies",{}); cutoff=now-timedelta(days=7)
    for p in proxies:
        k=p["id"]; entry=hist.setdefault(k,{"points":[],"first_seen":stamp})
        points=entry.setdefault("points",[])
        points.append({"at":stamp,"ok":p["mtproto_ok"],"rtt_ms":p["mtproto_rtt_ms"]})
        entry["points"]=[x for x in points if datetime.fromisoformat(x["at"])>=cutoff]
        points=entry["points"]; good=sum(1 for x in points if x["ok"])
        p["uptime_7d"]=round(good/len(points)*100,1) if points else (100.0 if p["mtproto_ok"] else 0.0)
        p["checks_7d"]=len(points); p["first_seen"]=entry["first_seen"]
    for k in list(hist):
        hist[k]["points"]=[x for x in hist[k].get("points",[]) if datetime.fromisoformat(x["at"])>=cutoff]
        if not hist[k]["points"]: del hist[k]
    proxies.sort(key=lambda p:(not p["mtproto_ok"],-(p["uptime_7d"]),p["mtproto_rtt_ms"] if p["mtproto_rtt_ms"] is not None else 10**9))
    sites=check_sites()
    payload={"generated_at":stamp,"test_location":"GitHub-hosted runner (region varies; not Iran)",
      "total":len(proxies),"tcp_alive":sum(bool(p["tcp_ok"]) for p in proxies),
      "mtproto_alive":sum(bool(p["mtproto_ok"]) for p in proxies),"countries":len({p["country_code"] for p in proxies if p.get("country_code")}),
      "geolocated":geo_count,"proxies":proxies,"channels":channels,
      "method_note":"Real MTProxy obfuscated2/FakeTLS handshake + MTProto req_pq_multi/resPQ nonce validation. RTT is checker round-trip time from GitHub runner, not download speed and not from Iranian networks."}
    (OUT/"proxies.json").write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding="utf-8")
    (OUT/"iranian-sites.json").write_text(json.dumps({"generated_at":stamp,"test_location":payload["test_location"],"note":"Direct Runner-to-site checks only; unrelated to MTProto proxy quality.","sites":sites},ensure_ascii=False,indent=2),encoding="utf-8")
    (OUT/"history.json").write_text(json.dumps({"generated_at":stamp,"retention_days":7,"proxies":hist},ensure_ascii=False,separators=(",",":")),encoding="utf-8")
    print(f'Collected {len(proxies)} proxies; real MTProto verified {payload["mtproto_alive"]}; geolocated {geo_count}; sites checked {len(sites)}.')
    print("Proxy secrets are never written to workflow logs.")

def tcp_check(p):
    start=time.perf_counter()
    try:
        with socket.create_connection((p["server"],p["port"]),timeout=CONFIG["connect_timeout_seconds"]): pass
        return {"tcp_ok":True,"latency_ms":round((time.perf_counter()-start)*1000)}
    except (OSError,TimeoutError): return {"tcp_ok":False,"latency_ms":None}

if __name__=="__main__": main()
