import json,urllib.request,time,yaml,concurrent.futures
def post(body):
    req=urllib.request.Request("https://api.globalping.io/v1/measurements",data=json.dumps(body).encode(),headers={"Content-Type":"application/json","User-Agent":"node-subs-test"})
    with urllib.request.urlopen(req,timeout=30) as r: return r.status,dict(r.headers),json.loads(r.read())
def get(mid):
    req=urllib.request.Request(f"https://api.globalping.io/v1/measurements/{mid}",headers={"User-Agent":"node-subs-test"})
    with urllib.request.urlopen(req,timeout=30) as r: return json.loads(r.read())
def measure(typ,target,opts):
    st,h,d=post({"type":typ,"target":target,"locations":[{"country":"CN"}],"limit":3,"measurementOptions":opts})
    print(typ,target,st,"ratelimit",h.get("X-RateLimit-Remaining"),d.get("id"))
    for _ in range(20):
        time.sleep(2); m=get(d["id"])
        if m["status"]=="finished": break
    out=[]
    for res in m["results"]:
        r=res["result"]; out.append((res["probe"].get("city"),r.get("status"),r.get("timings"),r.get("statusCode"),(r.get("rawOutput") or "")[:80]))
    print(typ,target,out)
    return out
proxies=yaml.safe_load(open('clash.yaml'))['proxies'][:6]
for p in proxies:
    try: measure("http",str(p['server']),{"port":int(p['port']),"protocol":"HTTP","request":{"path":"/"}})
    except Exception as e: print("ERR",p['server'],e)
try: measure("ping",str(proxies[0]['server']),{"packets":3})
except Exception as e: print("ping ERR",e)
