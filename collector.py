#!/usr/bin/env python3
"""Collect and monitor public Telegram MTProto and Web/SOCKS proxies."""
from __future__ import annotations
import concurrent.futures, hashlib, html, ipaddress, json, re, socket, ssl, time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse, quote
import requests
from mtproxy_checker import CheckOptions, check_proxy

ROOT=Path(__file__).resolve().parent
CONFIG=json.loads((ROOT/"config.json").read_text(encoding="utf-8"))
OUT=ROOT/"data"; OUT.mkdir(exist_ok=True)
SESSION=requests.Session()
SESSION.headers.update({"User-Agent":"Mozilla/5.0 (compatible; HamyarMTProtoMonitor/4.0)"})
TG_PATTERN=re.compile(r"""(?:tg://(?:proxy|socks|webproxy)\?[^\s"<>]+|https://t\.me/(?:proxy|socks|webproxy)\?[^\s"<>]+)""",re.I)
URI_PATTERN=re.compile(r'(?:(?:socks5|socks4|https?)://[^\s"\'<>]+)',re.I)

def clean_url(raw):
    return html.unescape(unquote(raw)).replace("&amp;","&").rstrip(").,;]}'\"")

def parse_mtproto(raw):
    raw=clean_url(raw)
    if not (raw.startswith("tg://proxy?") or raw.startswith("https://t.me/proxy?")): return None
    q=parse_qs(urlparse(raw).query)
    server=(q.get("server") or [""])[0].strip(); secret=(q.get("secret") or [""])[0]
    try: port=int((q.get("port") or [""])[0])
    except (TypeError,ValueError): return None
    if not server or not 1<=port<=65535 or not re.fullmatch(r"[0-9a-fA-F]{32,}",secret or "") or len(secret)%2: return None
    return {"server":server,"port":port,"secret":secret.lower()}

def parse_telegram_webproxy(raw):
    raw=clean_url(raw)
    if not raw.startswith(("tg://webproxy?","https://t.me/webproxy?")): return None
    q=parse_qs(urlparse(raw).query)
    host=(q.get("server") or q.get("host") or [""])[0].strip()
    secret=(q.get("secret") or [""])[0].strip()
    if not host or not re.fullmatch(r"[0-9a-fA-F]{32}|dd[0-9a-fA-F]{32}|ee[0-9a-fA-F]{32,}",secret): return None
    return {"type":"webproxy","server":host,"port":443,"secret":secret.lower(),"source_format":"telegram_webproxy"}
def parse_web(raw):
    raw=clean_url(raw)
    if raw.startswith(("tg://socks?","https://t.me/socks?")):
        q=parse_qs(urlparse(raw).query)
        host=(q.get("server") or [""])[0].strip()
        try: port=int((q.get("port") or [""])[0])
        except (TypeError,ValueError): return None
        user=(q.get("user") or [""])[0]; password=(q.get("pass") or [""])[0]
        if not host or not 1<=port<=65535: return None
        return {"type":"socks5","server":host,"port":port,"username":user,"password":password,"source_format":"telegram_socks"}
    try: u=urlparse(raw)
    except ValueError: return None
    scheme=u.scheme.lower()
    if scheme not in ("http","https","socks5","socks4") or not u.hostname or not u.port: return None
    if not 1<=u.port<=65535: return None
    return {"type":scheme,"server":u.hostname,"port":u.port,"username":unquote(u.username or ""),
            "password":unquote(u.password or ""),"source_format":"uri"}

def make_id(item):
    raw="|".join(str(item.get(k,"")) for k in ("type","server","port","username","password")).lower()
    return hashlib.sha256(raw.encode()).hexdigest()[:20]

def collect_mtproto_sources(mt):
    """Import public MTProto links from configured plain-text feeds; all entries are re-verified locally."""
    stats=[]
    for source in CONFIG.get("mtproto_sources",[]):
        name=source["name"]; url=source["url"]; count=0
        try:
            response=SESSION.get(url,timeout=18); response.raise_for_status()
            body=response.text[:2_000_000]
            candidates=TG_PATTERN.findall(body)
            # Also accept one bare Telegram proxy URL per line after HTML entity cleanup.
            for line in body.splitlines():
                line=clean_url(line.strip())
                if line.startswith(("tg://proxy?","https://t.me/proxy?")):
                    candidates.append(line)
            for raw in candidates:
                p=parse_mtproto(raw)
                if not p: continue
                key=hashlib.sha256((p["server"].lower()+":"+str(p["port"])+":"+p["secret"]).encode()).hexdigest()[:20]
                entry=mt.setdefault(key,{**p,"id":key,"sources":[]})
                if name not in entry["sources"]: entry["sources"].append(name)
                count+=1
            print(f"[MT_SOURCE] {name}: {count} candidates")
        except (requests.RequestException,ValueError) as exc:
            print(f"[WARN] MTProto source {name}: {type(exc).__name__}")
        stats.append({"channel":name,"mtproto_found":count,"web_found":0,"source_type":"github_feed"})
    return stats


def collect():
    mt={}; web={}; stats=[]
    for channel in CONFIG["telegram_channels"]:
        mt_count=0; web_count=0
        try:
            r=SESSION.get(f"https://t.me/s/{channel}",timeout=18); r.raise_for_status()
            body=r.text
            for raw in TG_PATTERN.findall(body):
                if "/webproxy?" in raw or raw.startswith("tg://webproxy?"):
                    p=parse_telegram_webproxy(raw)
                    if p:
                        k=hashlib.sha256((p["server"].lower()+":"+p["secret"]).encode()).hexdigest()[:20]
                        web.setdefault(k,{**p,"id":k,"sources":[]})
                        if channel not in web[k]["sources"]: web[k]["sources"].append(channel)
                        web_count+=1
                elif "/socks?" in raw or raw.startswith("tg://socks?"):
                    p=parse_web(raw)
                    if p:
                        k=make_id(p); web.setdefault(k,{**p,"id":k,"sources":[]})
                        if channel not in web[k]["sources"]: web[k]["sources"].append(channel)
                        web_count+=1
                else:
                    p=parse_mtproto(raw)
                    if p:
                        k=hashlib.sha256((p["server"].lower()+":"+str(p["port"])+":"+p["secret"]).encode()).hexdigest()[:20]
                        mt.setdefault(k,{**p,"id":k,"sources":[]})
                        if channel not in mt[k]["sources"]: mt[k]["sources"].append(channel)
                        mt_count+=1
            for raw in URI_PATTERN.findall(body):
                p=parse_web(raw)
                if p:
                    k=make_id(p); web.setdefault(k,{**p,"id":k,"sources":[]})
                    if channel not in web[k]["sources"]: web[k]["sources"].append(channel)
                    web_count+=1
        except requests.RequestException as exc: print(f"[WARN] @{channel}: {type(exc).__name__}")
        stats.append({"channel":channel,"mtproto_found":mt_count,"web_found":web_count})
        time.sleep(.2)
    stats.extend(collect_mtproto_sources(mt))
    for p in collect_public_proxy_sources():
        web.setdefault(p["id"],p)
    return list(mt.values()),list(web.values()),stats


def parse_public_proxy_line(raw, protocol):
    raw=clean_url(raw.strip())
    if not raw or raw.startswith(("#","//",";")): return None
    if "://" in raw:
        p=parse_web(raw)
        if p: p["type"]=p["type"].replace("socks5h","socks5")
        return p
    # Public feeds commonly use ip:port, user:pass@ip:port, or ip:port:user:pass.
    auth=""; endpoint=raw
    if "@" in raw:
        auth,endpoint=raw.rsplit("@",1)
    parts=endpoint.rsplit(":",1)
    if len(parts)!=2: return None
    host,port_text=parts
    if not port_text.isdigit(): return None
    try: port=int(port_text)
    except ValueError: return None
    username=password=""
    if auth:
        if ":" not in auth: return None
        username,password=auth.split(":",1)
    if not host or not 1<=port<=65535 or protocol not in ("http","https","socks4","socks5"): return None
    return {"type":protocol,"server":host.strip("[]"),"port":port,"username":username,
            "password":password,"source_format":"public_list"}
    
def collect_public_proxy_sources():
    found={}
    for source in CONFIG.get("proxy_sources",[]):
        name=source["name"]; protocol=source["type"]; url=source["url"]
        try:
            response=SESSION.get(url,timeout=12); response.raise_for_status()
            count=0
            for line in response.text.splitlines():
                p=parse_public_proxy_line(line,protocol)
                if not p: continue
                key=make_id(p)
                found.setdefault(key,{**p,"id":key,"sources":[]})
                if name not in found[key]["sources"]: found[key]["sources"].append(name)
                count+=1
                if count>=100: break
            print(f"[SOURCE] {name}/{protocol}: {count} candidates")
        except (requests.RequestException,ValueError) as exc:
            print(f"[WARN] proxy source {name}/{protocol}: {type(exc).__name__}")
    return list(found.values())

def tcp_check(p):
    start=time.perf_counter()
    try:
        with socket.create_connection((p["server"],p["port"]),timeout=CONFIG["connect_timeout_seconds"]):
            pass
        return {"tcp_ok":True,"latency_ms":round((time.perf_counter()-start)*1000)}
    except (OSError,TimeoutError):
        return {"tcp_ok":False,"latency_ms":None}

def verify_mtproto(p):
    url=f'https://t.me/proxy?server={quote(p["server"],safe="")}&port={p["port"]}&secret={p["secret"]}'
    try:
        result=check_proxy(url,CheckOptions(connect_timeout=3.0,response_timeout=3.0))
        return {"mtproto_ok":bool(result.ok),"mtproto_rtt_ms":getattr(result,"rtt_ms",None),
                "mtproto_mode":getattr(result,"mode",None),"mtproto_dc":getattr(result,"dc",None),
                "mtproto_error":None if result.ok else getattr(result,"error_code","CHECK_FAILED")}
    except Exception as exc:
        return {"mtproto_ok":False,"mtproto_rtt_ms":None,"mtproto_mode":None,"mtproto_dc":None,"mtproto_error":type(exc).__name__}

def test_web_proxy(p):
    start=time.perf_counter(); s=None
    try:
        connect_host=p["server"].split("/",1)[0] if p["type"]=="webproxy" else p["server"]
        s=socket.create_connection((connect_host,p["port"]),timeout=4)
        if p["type"]=="webproxy":
            host=p["server"].split("/",1)[0]
            s=ssl.create_default_context().wrap_socket(s,server_hostname=host)
            s.settimeout(4)
            s.sendall(("GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n").encode())
            response=s.recv(1024)
            if not response.startswith(b"HTTP/"): raise OSError("WEB_TLS_HTTP_FAILED")
            match=re.search(rb"HTTP/\d(?:\.\d)?\s+(\d{3})",response)
            status=int(match.group(1)) if match else 0
            return {"web_ok":0<status<500,"web_rtt_ms":round((time.perf_counter()-start)*1000,1),"web_error":None if 0<status<500 else "HTTP_ERROR","web_test":"TLS+HTTP reachability only; secret/bridge not verified"}
        if p["type"]=="https": s=ssl.create_default_context().wrap_socket(s,server_hostname=p["server"])
        if p["type"] in ("socks5","socks4"):
            if p["type"]=="socks5":
                methods=b"\x00\x02" if p.get("username") or p.get("password") else b"\x00"
                s.sendall(b"\x05"+bytes([len(methods)])+methods); ans=s.recv(2)
                if len(ans)!=2 or ans[0]!=5 or ans[1]==255: raise OSError("SOCKS5_AUTH_METHOD_FAILED")
                if ans[1]==2:
                    u=p.get("username","").encode(); pw=p.get("password","").encode()
                    if len(u)>255 or len(pw)>255: raise OSError("SOCKS5_CREDENTIAL_TOO_LONG")
                    s.sendall(b"\x01"+bytes([len(u)])+u+bytes([len(pw)])+pw)
                    auth=s.recv(2)
                    if len(auth)!=2 or auth[1]!=0: raise OSError("SOCKS5_AUTH_FAILED")
                s.sendall(b"\x05\x01\x00\x03\x0fapi.telegram.org\x01\xbb")
                reply=s.recv(4)
                if len(reply)!=4 or reply[1]!=0: raise OSError("SOCKS5_CONNECT_FAILED")
            else:
                user=p.get("username","").encode(); pw=p.get("password","").encode()
                if user or pw: raise OSError("SOCKS4_AUTH_NOT_SUPPORTED")
                s.sendall(b"\x04\x01\x01\xbb\x00\x00\x00\x01\x00api.telegram.org\x00")
                reply=s.recv(8)
                if len(reply)!=8 or reply[1]!=0x5a: raise OSError("SOCKS4_CONNECT_FAILED")
        else:
            auth=""
            if p.get("username") or p.get("password"):
                import base64
                auth="Proxy-Authorization: Basic "+base64.b64encode((p.get("username","")+":"+p.get("password","")).encode()).decode()+"\r\n"
            s.sendall(("CONNECT api.telegram.org:443 HTTP/1.1\r\nHost: api.telegram.org:443\r\n"+auth+"Connection: close\r\n\r\n").encode())
            response=s.recv(1024)
            if not re.search(rb"HTTP/\d(?:\.\d)?\s+(?:200|407)\b",response):
                raise OSError("HTTP_CONNECT_REJECTED")
            if b" 407 " in response: raise OSError("HTTP_PROXY_AUTH_REQUIRED")
        return {"web_ok":True,"web_rtt_ms":round((time.perf_counter()-start)*1000,1),"web_error":None}
    except Exception as exc:
        return {"web_ok":False,"web_rtt_ms":None,"web_error":str(exc)[:80] if isinstance(exc,OSError) else type(exc).__name__}
    finally:
        try:
            if s: s.close()
        except Exception: pass


def measure_download(p):
    """Bounded 256 KiB HTTPS download through generic HTTP/SOCKS proxies only."""
    if p.get("type") not in ("http","https","socks4","socks5"):
        return {"download_mbps":None,"download_bytes":0,"download_note":"Telegram WEB Proxy is not a generic HTTP tunnel"}
    scheme=p["type"]
    auth=""
    if p.get("username") or p.get("password"):
        from urllib.parse import quote as q
        auth=q(p.get("username",""),safe="")+":"+q(p.get("password",""),safe="")+"@"
    proxy_url=f"{scheme}://{auth}{p['server']}:{p['port']}"
    proxies={"http":proxy_url,"https":proxy_url}
    start=time.perf_counter(); total=0
    try:
        with SESSION.get("https://speed.cloudflare.com/__down?bytes=262144",proxies=proxies,
                         timeout=(6,12),stream=True) as response:
            response.raise_for_status()
            for chunk in response.iter_content(16384):
                if not chunk: continue
                total+=len(chunk)
                if total>=262144: break
        elapsed=max(time.perf_counter()-start,0.001)
        if total<32768: raise OSError("DOWNLOAD_TOO_SMALL")
        return {"download_mbps":round(total*8/elapsed/1_000_000,2),"download_bytes":total,
                "download_note":"256 KiB capped HTTPS sample from GitHub runner"}
    except Exception as exc:
        return {"download_mbps":None,"download_bytes":total,"download_note":type(exc).__name__}

def resolve_ip(host):
    host=host.split("/",1)[0]
    try: ipaddress.ip_address(host); return host
    except ValueError: pass
    try: return socket.gethostbyname(host)
    except OSError: return None

def geolocate(groups):
    all_items=[p for group in groups for p in group]
    ip_by_id={p["id"]:resolve_ip(p["server"]) for p in all_items}
    unique=list(dict.fromkeys(ip for ip in ip_by_id.values() if ip)); geo={}
    for start in range(0,len(unique),100):
        batch=unique[start:start+100]
        try:
            r=SESSION.post("http://ip-api.com/batch?fields=status,message,query,country,countryCode,hosting,proxy,mobile",
                json=[{"query":ip} for ip in batch],timeout=18); r.raise_for_status()
            for item in r.json():
                if item.get("status")=="success":
                    geo[item["query"]]={"country":item.get("country"),"country_code":item.get("countryCode"),
                        "hosting":item.get("hosting"),"proxy_network":item.get("proxy"),"mobile_network":item.get("mobile")}
        except (requests.RequestException,ValueError) as exc: print(f"[WARN] geolocation: {type(exc).__name__}")
    for p in all_items:
        ip=ip_by_id.get(p["id"]); d=geo.get(ip,{})
        p.update({"resolved_ip":ip,"country":d.get("country","نامشخص"),"country_code":d.get("country_code"),
                  "hosting_network":d.get("hosting"),"proxy_network":d.get("proxy_network"),"mobile_network":d.get("mobile_network")})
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

def write_subscriptions(proxies, web_proxies):
    """Publish plain-text Telegram import lists; only verified entries are included."""
    sub_dir=ROOT/"sub"; sub_dir.mkdir(parents=True,exist_ok=True)
    mt=[p for p in proxies if p.get("mtproto_ok") and p.get("server") and p.get("secret")]
    mt.sort(key=lambda p:(-(p.get("uptime_7d") or 0),p.get("mtproto_rtt_ms") if p.get("mtproto_rtt_ms") is not None else 10**9))
    mt_links=[f'https://t.me/proxy?server={quote(p["server"],safe="")}&port={p["port"]}&secret={quote(p["secret"],safe="")}' for p in mt]
    web=[]; socks5_links=[]; http_links=[]; socks4_links=[]
    for p in web_proxies:
        if not p.get("web_ok") or not p.get("server"): continue
        if p.get("type")=="webproxy" and p.get("secret"):
            web.append("https://t.me/webproxy?server="+quote(p["server"],safe="")+"&secret="+quote(p["secret"],safe=""))
        elif p.get("type")=="socks5":
            url="https://t.me/socks?server="+quote(p["server"],safe="")+"&port="+str(p["port"])
            if p.get("username"): url+="&user="+quote(p["username"],safe="")
            if p.get("password"): url+="&pass="+quote(p["password"],safe="")
            socks5_links.append(url)
            if p.get("source_format")=="telegram_socks": web.append(url)
        elif p.get("type") in ("http","https"):
            auth=quote(p.get("username",""),safe="")+":"+quote(p.get("password",""),safe="@")
            prefix=auth+"@" if p.get("username") or p.get("password") else ""
            http_links.append(p["type"]+"://"+prefix+p["server"]+":"+str(p["port"]))
        elif p.get("type")=="socks4":
            socks4_links.append("socks4://"+p["server"]+":"+str(p["port"]))
    fast=[p for p in mt if p.get("mtproto_rtt_ms") is not None]; fast.sort(key=lambda p:p["mtproto_rtt_ms"])
    stable=sorted(mt,key=lambda p:(-(p.get("uptime_30d") or 0),p.get("mtproto_rtt_ms") or 10**9))
    fast_links=[f'https://t.me/proxy?server={quote(p["server"],safe="")}&port={p["port"]}&secret={quote(p["secret"],safe="")}' for p in fast[:30]]
    stable_links=[f'https://t.me/proxy?server={quote(p["server"],safe="")}&port={p["port"]}&secret={quote(p["secret"],safe="")}' for p in stable[:30]]
    lists={"mtproto.txt":mt_links,"webproxy.txt":web,"socks5.txt":socks5_links,"http.txt":http_links,"socks4.txt":socks4_links,"all.txt":mt_links+web+socks5_links,"top.txt":mt_links[:10],"fast.txt":fast_links,"stable.txt":stable_links}
    country_dir=sub_dir/"countries"; country_dir.mkdir(exist_ok=True)
    for code in sorted({p.get("country_code") for p in mt if p.get("country_code")}):
        rows=[p for p in mt if p.get("country_code")==code]
        lists[f"countries/{code.lower()}.txt"]=[f'https://t.me/proxy?server={quote(p["server"],safe="")}&port={p["port"]}&secret={quote(p["secret"],safe="")}' for p in rows]
    for filename,links in lists.items():
        target=sub_dir/filename; target.parent.mkdir(parents=True,exist_ok=True)
        target.write_text("\n".join(dict.fromkeys(links))+("\n" if links else ""),encoding="utf-8")
    print("Subscription feeds: "+", ".join(f"{name}={len(set(links))}" for name,links in lists.items()))

def main():
    now=datetime.now(timezone.utc); stamp=now.isoformat()
    proxies,web_proxies,channels=collect()
    workers=max(1,min(int(CONFIG["max_workers"]),30))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for p,c in zip(proxies,pool.map(tcp_check,proxies)): p.update(c)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for p,c in zip(proxies,pool.map(verify_mtproto,proxies)): p.update(c)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for p,c in zip(web_proxies,pool.map(test_web_proxy,web_proxies)): p.update(c)
    speed_candidates=[p for p in web_proxies if p.get("web_ok") and p.get("type") in ("http","https","socks4","socks5")][:50]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers,10)) as pool:
        for p,c in zip(speed_candidates,pool.map(measure_download,speed_candidates)): p.update(c)
    geo_count=geolocate((proxies,web_proxies))
    history_path=OUT/"history.json"
    try: history=json.loads(history_path.read_text(encoding="utf-8"))
    except (OSError,ValueError): history={"proxies":{},"web_proxies":{}}
    cutoff=now-timedelta(days=30)
    for group_name,group,ok_key,rtt_key in (("proxies",proxies,"mtproto_ok","mtproto_rtt_ms"),("web_proxies",web_proxies,"web_ok","web_rtt_ms")):
        hist=history.setdefault(group_name,{})
        for p in group:
            entry=hist.setdefault(p["id"],{"points":[],"first_seen":stamp})
            points=entry.setdefault("points",[]); points.append({"at":stamp,"ok":bool(p.get(ok_key)),"rtt_ms":p.get(rtt_key)})
            entry["points"]=[x for x in points if datetime.fromisoformat(x["at"])>=cutoff]
            points=entry["points"]; points7=[x for x in points if datetime.fromisoformat(x["at"])>=now-timedelta(days=7)]
            p["uptime_7d"]=round(sum(1 for x in points7 if x["ok"])/len(points7)*100,1) if points7 else (100.0 if p.get(ok_key) else 0.0)
            p["uptime_30d"]=round(sum(1 for x in points if x["ok"])/len(points)*100,1) if points else (100.0 if p.get(ok_key) else 0.0)
            p["checks_7d"]=len(points7); p["checks_30d"]=len(points); p["history_30d"]=[{"at":x["at"],"ok":x["ok"],"rtt_ms":x.get("rtt_ms")} for x in points]; p["first_seen"]=entry["first_seen"]
        for k in list(hist):
            hist[k]["points"]=[x for x in hist[k].get("points",[]) if datetime.fromisoformat(x["at"])>=cutoff]
            if not hist[k]["points"]: del hist[k]
    proxies.sort(key=lambda p:(not p["mtproto_ok"],-(p["uptime_7d"]),p["mtproto_rtt_ms"] if p["mtproto_rtt_ms"] is not None else 10**9))
    web_proxies.sort(key=lambda p:(not p["web_ok"],-(p["uptime_7d"]),p["web_rtt_ms"] if p["web_rtt_ms"] is not None else 10**9))
    sites=check_sites()
    write_subscriptions(proxies,web_proxies)
    payload={"generated_at":stamp,"test_location":"GitHub-hosted runner (region varies; not Iran)",
      "total":len(proxies),"tcp_alive":sum(bool(p.get("tcp_ok")) for p in proxies),
      "mtproto_alive":sum(bool(p["mtproto_ok"]) for p in proxies),"countries":len({p["country_code"] for p in proxies+web_proxies if p.get("country_code")}),
      "geolocated":geo_count,"proxies":proxies,"web_total":len(web_proxies),"web_alive":sum(bool(p["web_ok"]) for p in web_proxies),
      "web_proxies":web_proxies,"channels":channels,"speed_test_note":"Generic HTTP/SOCKS only; bounded 256 KiB HTTPS sample from GitHub runner. Not a real Iranian-user speed test.",
      "method_note":"MTProto: real obfuscated2/FakeTLS handshake + req_pq_multi/resPQ nonce validation. Web proxies: SOCKS4/5 negotiation and CONNECT to api.telegram.org:443, or HTTP(S) CONNECT. RTT is from GitHub runner, not Iranian network testing. Download Mbps is a capped 256 KiB HTTPS sample for generic HTTP/SOCKS only; Telegram MTProto and Telegram WEB Proxy do not get a fabricated download-speed score."}
    (OUT/"proxies.json").write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding="utf-8")
    (OUT/"iranian-sites.json").write_text(json.dumps({"generated_at":stamp,"test_location":payload["test_location"],"note":"Direct Runner-to-site checks only; unrelated to proxy quality.","sites":sites},ensure_ascii=False,indent=2),encoding="utf-8")
    (OUT/"history.json").write_text(json.dumps({"generated_at":stamp,"retention_days":7,**history},ensure_ascii=False,separators=(",",":")),encoding="utf-8")
    print(f'Collected MTProto {len(proxies)} (verified {payload["mtproto_alive"]}); Web/SOCKS {len(web_proxies)} (verified {payload["web_alive"]}); geolocated {geo_count}; sites {len(sites)}.')
    print("Proxy credentials are not printed in workflow logs.")

if __name__=="__main__": main()
