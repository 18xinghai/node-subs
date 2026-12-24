import base64, hashlib, json, re, asyncio, requests, websockets, yaml
SECRET="token_20230313000136kwyktxb0tgspm00yo5"
def guardret(g):
    key=g[:8]; num=int(g[12:]) if len(g)>12 else 0
    v=str(num*2+16); k=key+"PTNo2n3Ev5"
    return base64.b64encode(''.join(chr(ord(c)^ord(k[i%len(k)])) for i,c in enumerate(v)).encode()).decode()
proxies=yaml.safe_load(open('clash.yaml'))['proxies'][:8]
hosts=[str(p['server']) for p in proxies]
print('hosts',hosts)
s=requests.Session()
h={'referer':'https://www.itdog.cn/batch_ping/','user-agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36'}
data={'host':"\r\n".join(hosts),'node_id':'1274,1226','cidr_filter':'true','gateway':'last'}
r=s.post('https://www.itdog.cn/batch_ping/',headers=h,data=data,timeout=30)
print('first',r.status_code,dict(s.cookies))
if 'guard' in s.cookies: s.cookies['guardret']=guardret(s.cookies['guard'])
r=s.post('https://www.itdog.cn/batch_ping/',headers=h,data=data,timeout=30)
c=r.content.decode(errors='ignore'); print('second',r.status_code,len(c))
m=re.search(r'err_tip_more\("<li>(.*?)</li>"\)',c); print('err',m.group(1) if m else None)
w=re.search(r"var wss_url='(.*)';",c); t=re.search(r"var task_id='(.*)';",c)
print('wss',bool(w),'task',bool(t))
if w and t:
    token=hashlib.md5((t.group(1)+SECRET).encode()).hexdigest()[8:-8]
    async def recv():
        async with websockets.connect(w.group(1)) as ws:
            await ws.send(json.dumps({"task_id":t.group(1),"task_token":token}))
            for _ in range(60):
                try: msg=await asyncio.wait_for(ws.recv(),timeout=10)
                except asyncio.TimeoutError: break
                print('WS',msg[:200])
                if json.loads(msg).get('type')=='finished': break
    asyncio.run(recv())
