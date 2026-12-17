#!/usr/bin/env python3
"""Run the optional Iran-side probe agent on a self-hosted GitHub Actions runner."""
from __future__ import annotations
import concurrent.futures, json, os, time
from datetime import datetime, timezone
from pathlib import Path
import requests
from mtproxy_checker import CheckOptions, check_proxy
from collector import test_web_proxy
ROOT=Path(__file__).resolve().parent
DATA=ROOT/"data"
payload=json.loads((DATA/"proxies.json").read_text(encoding="utf-8"))
sites_cfg=json.loads((ROOT/"config.json").read_text(encoding="utf-8")).get("iranian_sites",[])
out={"generated_at":datetime.now(timezone.utc).isoformat(),"test_location":os.getenv("HAMYAR_PROBE_NAME","Iran self-hosted runner"),"runner_label":"iran-probe","proxy_checks":[],"generic_proxy_checks":[],"sites":[]}
for p in payload.get("proxies",[]):
    if not p.get("server") or not p.get("secret"): continue
    url=f'https://t.me/proxy?server={p["server"]}&port={p["port"]}&secret={p["secret"]}'
    start=time.perf_counter()
    try:
        result=check_proxy(url,CheckOptions(connect_timeout=4.0,response_timeout=4.0))
        out["proxy_checks"].append({"id":p.get("id"),"mtproto_ok":bool(result.ok),"rtt_ms":round((time.perf_counter()-start)*1000,1),"dc":getattr(result,"dc",None),"error":None if result.ok else getattr(result,"error_code","CHECK_FAILED")})
    except Exception as exc:
        out["proxy_checks"].append({"id":p.get("id"),"mtproto_ok":False,"rtt_ms":None,"dc":None,"error":type(exc).__name__})
# Test public HTTP/SOCKS candidates from Iran using real protocol negotiation.
# MTProto is Telegram-specific and cannot be used as a general HTTP tunnel to bank websites.
generic_candidates=[x for x in payload.get("web_proxies",[]) if x.get("type") in ("http","https","socks4","socks5")]
def iran_check(proxy):
    return proxy,test_web_proxy(proxy)
with concurrent.futures.ThreadPoolExecutor(max_workers=30) as pool:
    for proxy,result in pool.map(iran_check,generic_candidates):
        out["generic_proxy_checks"].append({"id":proxy.get("id"),"type":proxy.get("type"),
            "server":proxy.get("server"),"port":proxy.get("port"),"country":proxy.get("country"),
            "country_code":proxy.get("country_code"),"sources":proxy.get("sources",[]),
            "web_ok":bool(result.get("web_ok")),"rtt_ms":result.get("web_rtt_ms"),
            "error":result.get("web_error")})

# Also verify access to selected Iranian public websites THROUGH each generic HTTP/SOCKS proxy.
# Limit the batch to 60 candidates to keep the regional run bounded.
site_candidates=generic_candidates[:60]
def site_proxy_url(proxy):
    from urllib.parse import quote
    scheme="socks5h" if proxy["type"]=="socks5" else ("socks4a" if proxy["type"]=="socks4" else proxy["type"])
    auth=""
    if proxy.get("username") or proxy.get("password"):
        auth=quote(proxy.get("username",""),safe="")+":"+quote(proxy.get("password",""),safe="")+"@"
    return f"{scheme}://{auth}{proxy['server']}:{proxy['port']}"

def check_site_through_proxy(args):
    proxy,site=args
    proxy_url=site_proxy_url(proxy)
    start=time.perf_counter()
    try:
        with requests.get(site["url"],proxies={"http":proxy_url,"https":proxy_url},
                          headers={"User-Agent":"Hamyar-Iran-Probe/1.0"},
                          timeout=(4,6),allow_redirects=True,stream=True) as response:
            status=response.status_code
            return proxy.get("id"),site["name"],status<500,status,round((time.perf_counter()-start)*1000,1),None
    except Exception as exc:
        return proxy.get("id"),site["name"],False,None,None,type(exc).__name__

site_results={}
tasks=[(proxy,site) for proxy in site_candidates for site in sites_cfg]
with concurrent.futures.ThreadPoolExecutor(max_workers=40) as pool:
    for pid,name,ok,status,latency,error in pool.map(check_site_through_proxy,tasks):
        site_results.setdefault(pid,[]).append({"name":name,"ok":ok,"status_code":status,
                                                 "latency_ms":latency,"error":error})
for item in out["generic_proxy_checks"]:
    checks=site_results.get(item["id"],[])
    item["iranian_site_checks"]=checks
    item["iranian_sites_ok"]=sum(1 for x in checks if x["ok"])
    item["iranian_sites_total"]=len(checks)
# Telegram supports a share link for SOCKS5, not for HTTP or SOCKS4.
from urllib.parse import quote
socks5_links=[]
for item in out["generic_proxy_checks"]:
    if item["type"]!="socks5" or not item["web_ok"]: continue
    original=next((x for x in payload.get("web_proxies",[]) if x.get("id")==item["id"]),{})
    link="https://t.me/socks?server="+quote(item["server"],safe="")+"&port="+str(item["port"])
    if original.get("username"): link+="&user="+quote(original["username"],safe="")
    if original.get("password"): link+="&pass="+quote(original["password"],safe="")
    socks5_links.append(link)
(ROOT/"sub").mkdir(exist_ok=True)
(ROOT/"sub"/"socks5-iran.txt").write_text("\n".join(dict.fromkeys(socks5_links))+("\n" if socks5_links else ""),encoding="utf-8")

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
