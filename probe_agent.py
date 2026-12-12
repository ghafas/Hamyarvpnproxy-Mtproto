#!/usr/bin/env python3
"""Run the optional Iran-side probe agent on a self-hosted GitHub Actions runner."""
from __future__ import annotations
import json, os, time
from datetime import datetime, timezone
from pathlib import Path
import requests
from mtproxy_checker import CheckOptions, check_proxy
ROOT=Path(__file__).resolve().parent
DATA=ROOT/"data"
payload=json.loads((DATA/"proxies.json").read_text(encoding="utf-8"))
sites_cfg=json.loads((ROOT/"config.json").read_text(encoding="utf-8")).get("iranian_sites",[])
out={"generated_at":datetime.now(timezone.utc).isoformat(),"test_location":os.getenv("HAMYAR_PROBE_NAME","Iran self-hosted runner"),"runner_label":"iran-probe","proxy_checks":[],"sites":[]}
for p in payload.get("proxies",[]):
    if not p.get("server") or not p.get("secret"): continue
    url=f'https://t.me/proxy?server={p["server"]}&port={p["port"]}&secret={p["secret"]}'
    start=time.perf_counter()
    try:
        result=check_proxy(url,CheckOptions(connect_timeout=4.0,response_timeout=4.0))
        out["proxy_checks"].append({"id":p.get("id"),"mtproto_ok":bool(result.ok),"rtt_ms":round((time.perf_counter()-start)*1000,1),"dc":getattr(result,"dc",None),"error":None if result.ok else getattr(result,"error_code","CHECK_FAILED")})
    except Exception as exc:
        out["proxy_checks"].append({"id":p.get("id"),"mtproto_ok":False,"rtt_ms":None,"dc":None,"error":type(exc).__name__})
session=requests.Session()
session.headers["User-Agent"]="Hamyar-Iran-Probe/1.0"
for site in sites_cfg:
    start=time.perf_counter()
    try:
        with session.get(site["url"],timeout=(6,12),allow_redirects=True,stream=True) as response:
            out["sites"].append({"name":site["name"],"url":site["url"],"ok":response.status_code<500,"status_code":response.status_code,"latency_ms":round((time.perf_counter()-start)*1000)})
    except requests.RequestException as exc:
        out["sites"].append({"name":site["name"],"url":site["url"],"ok":False,"status_code":None,"latency_ms":None,"error":type(exc).__name__})
(DATA/"probes").mkdir(parents=True,exist_ok=True)
(DATA/"probes"/"iran.json").write_text(json.dumps(out,ensure_ascii=False,indent=2),encoding="utf-8")
print(f"Iran probe completed: {sum(x['mtproto_ok'] for x in out['proxy_checks'])}/{len(out['proxy_checks'])} MTProto, {sum(x['ok'] for x in out['sites'])}/{len(out['sites'])} sites.")
