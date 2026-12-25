#!/usr/bin/env python3
"""Real delay-test nodes in clash.yaml via a local mihomo instance and
rewrite clash.yaml + v2.txt keeping only working nodes.

Runs in GitHub Actions (full internet egress). The local VM cannot reach
node servers, so testing must happen here.

Keep rules:
- delay test TWICE (round 2 retests round-1 survivors; both must
  succeed < 3000ms -- one lucky generate_204 pass kept many dead
  nodes, user measured only 32/189 usable 2026-12-25), then
  China-side TCP check via
  Globalping CN probes (itdog.cn POST is 405 from non-CN IPs, verified
  2026-12-24; check-host has no CN nodes) -> keep best N by CN tcp ms.
  N comes from $KEEP_NODES, else test-config.json {"keep": N} in the
  repo (push_subs.py --keep writes/pushes it before clash/v2, so each
  push filters to its own N), else 200. Two-stage updates: stage 1
  pool 600 keep 150 (fast publish), stage 2 all deduped nodes (~6000,
  delay test ~5min at concurrency 60/timeout 3s) keep best 200.
  CN probe results are cached in cn-cache.json (committed by the
  workflow) for 2h, so stage 2 reuses stage 1 probes instead of
  doubling Globalping usage past its ~250/hour unauthenticated limit.
  US delay alone kept many nodes unreachable from China (user filtered
  140+ of 186), so CN reachability is the deciding filter.
- then a REAL download test through each CN-reachable candidate
  (mihomo listener per node, 512KB from speed.cloudflare.com,
  8s cap, batches of 24): keep only >= 50KB/s and >= 128KB fetched,
  ranked by measured throughput. CN TCP handshake alone proves the
  port is open, not that the proxy handshake/quota works -- that gap
  is why most of the 189 kept on 2026-12-25 were dead for the user.
  If download passes < 20 (test-env problem), fall back to CN ranking.
- diversity cap: at most 5 kept nodes per /24 subnet (domain servers
  key by registrable domain -- resolving them collapses all
  CDN-fronted nodes into a few anycast /24s; IPv6 by /64).
  2026-12-25 one provider's same-/24 ss batch flooded
  the kept list and none of it worked for the user, so ranking alone
  is not enough -- force spread across subnets. CN candidates are
  pre-capped at 8 per /24 so the final 5-cap still has enough
  distinct subnets to fill the keep target.
- anytls                           -> CN TCP check only
- wireguard                        -> drop (UDP, untestable, user asked to remove 2026-12-24)
- proxy mihomo cannot load         -> keep untested
- everything else                  -> drop
Guards: if kept < 20, or if every tested node fails (environment problem),
exit non-zero without touching the files.
"""
import base64, concurrent.futures, ipaddress, json, os, pathlib, secrets
import socket, subprocess, sys, tempfile, time, urllib.parse, urllib.request
from collections import Counter

import yaml

BASE = pathlib.Path(__file__).parent
UNTESTED_TYPES = {"anytls"}
DROP_TYPES = {"wireguard"}
TEST_URL = "http://www.gstatic.com/generate_204"


def keep_count():
    if os.environ.get("KEEP_NODES"):
        return int(os.environ["KEEP_NODES"])
    try:
        return int(json.loads((BASE / "test-config.json").read_text())["keep"])
    except Exception:
        return 200


def v2_name(line):
    if line.startswith("vmess://"):
        s = line[8:].strip()
        s += "=" * (-len(s) % 4)
        try:
            return json.loads(base64.b64decode(s)).get("ps", "")
        except Exception:
            return ""
    return urllib.parse.unquote(urllib.parse.urlparse(line).fragment or "")


MAX_PER_SUBNET = 8  # was 5; dl_passed 95 -> kept 86 on 2026-12-25, cap was binding
CAND_MAX_PER_SUBNET = 8


def _subnet_of_ip(ip):
    addr = ipaddress.ip_address(ip)
    bits = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{ip}/{bits}", strict=False))


def subnet_keys(proxies):
    """Map proxy name -> diversity key.

    IP servers key by /24 (IPv6: /64) -- that is where provider
    batches flood from. Domain servers key by registrable domain,
    NOT by resolved IP: CDN-fronted nodes (vless/vmess via
    Cloudflare) all resolve into a handful of anycast /24s, and
    capping those at 5 collapsed a 200-node keep to 23 on
    2026-12-25. Per-domain cap still stops one provider's
    subdomains flooding the list.
    """
    keys = {}
    for p in proxies:
        server = str(p.get("server") or "").lower()
        try:
            keys[p["name"]] = _subnet_of_ip(server)
        except ValueError:
            labels = [x for x in server.split(".") if x]
            keys[p["name"]] = "domain:" + ".".join(labels[-2:]) \
                if len(labels) >= 2 else f"host:{server}"
    return keys


def diverse_take(ranked, limit, keys, max_per=MAX_PER_SUBNET, counts=None):
    """Take up to `limit` from best-first `ranked`, at most `max_per`
    per subnet key. `counts` carries already-kept subnet usage so a
    later group (untested) shares the same cap. Returns (taken, counts).
    """
    counts = Counter(counts or {})
    taken = []
    for p in ranked:
        if len(taken) >= limit:
            break
        key = keys.get(p["name"], f"host:{p.get('server')}")
        if counts[key] >= max_per:
            continue
        counts[key] += 1
        taken.append(p)
    return taken, counts


def delay_test(proxies):
    """Return (delays{name:ms}, unsupported{name})."""
    secret = secrets.token_hex(16)
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]; s.close()
    cfg = {"mixed-port": 0, "allow-lan": False, "mode": "global",
           "log-level": "warning", "ipv6": False,
           "external-controller": f"127.0.0.1:{port}", "secret": secret,
           "proxies": proxies, "rules": ["MATCH,DIRECT"]}
    tmp = tempfile.mkdtemp(prefix="mihomo-test-")
    cfgp = pathlib.Path(tmp) / "config.yaml"
    cfgp.write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False))
    proc = subprocess.Popen([str(BASE / "mihomo"), "-d", tmp, "-f", str(cfgp)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"

    def api(path, timeout=10):
        req = urllib.request.Request(base + path,
                                     headers={"Authorization": f"Bearer {secret}"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())

    try:
        deadline = time.time() + 20
        while True:
            if proc.poll() is not None:
                raise RuntimeError("mihomo exited during startup (bad config?)")
            try:
                api("/version", timeout=2); break
            except Exception:
                if time.time() > deadline:
                    raise RuntimeError("mihomo API not ready")
                time.sleep(0.3)
        try:
            present = set(api("/proxies").get("proxies", {}).keys())
        except Exception:
            present = None
        qurl = urllib.parse.quote(TEST_URL, safe="")

        def delay(p):
            name = p["name"]
            if present is not None and name not in present:
                return name, None, "unsupported"
            path = (f"/proxies/{urllib.parse.quote(name, safe='')}"
                    f"/delay?url={qurl}&timeout=3000")
            try:
                d = api(path, timeout=5).get("delay")
                if isinstance(d, int) and 0 < d < 3000:
                    return name, d, None
                return name, None, "slow"
            except Exception:
                return name, None, "fail"

        def run_round(pool):
            out, unsup = {}, set()
            with concurrent.futures.ThreadPoolExecutor(60) as ex:
                for name, d, err in ex.map(delay, pool):
                    if d is not None:
                        out[name] = d
                    elif err == "unsupported":
                        unsup.add(name)
            return out, unsup

        # Two rounds, both must succeed: round 2 retests only round-1
        # survivors (cheap) and kills one-lucky-pass dead nodes.
        round1, unsupported = run_round(proxies)
        survivors = [p for p in proxies if p["name"] in round1]
        round2, _ = run_round(survivors)
        delays = {n: max(round1[n], round2[n]) for n in round2}
        return delays, unsupported, len(round1)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


DL_URL = "https://speed.cloudflare.com/__down?bytes=524288"
DL_MIN_BPS = 50_000      # 50 KB/s floor
DL_MIN_BYTES = 131_072   # must actually fetch at least 128KB
DL_TIMEOUT = 8           # seconds per node
DL_BATCH = 24            # listeners (concurrent downloads) per mihomo


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]; s.close()
    return port


def download_test(proxies):
    """Real throughput test through each proxy. Returns {name: bytes/s}.

    One mihomo per batch of DL_BATCH, each node bound to its own mixed
    listener (listener `proxy:` field), downloads run concurrently.
    Only nodes fetching >= DL_MIN_BYTES at >= DL_MIN_BPS are returned.
    """
    speeds = {}
    for i in range(0, len(proxies), DL_BATCH):
        batch = proxies[i:i + DL_BATCH]
        ports = [_free_port() for _ in batch]
        cfg = {"mixed-port": 0, "allow-lan": False, "mode": "global",
               "log-level": "warning", "ipv6": False,
               "external-controller": f"127.0.0.1:{_free_port()}",
               "proxies": batch,
               "listeners": [{"name": f"in{j}", "type": "mixed",
                              "port": ports[j], "listen": "127.0.0.1",
                              "proxy": p["name"]}
                             for j, p in enumerate(batch)],
               "rules": ["MATCH,DIRECT"]}
        tmp = tempfile.mkdtemp(prefix="mihomo-dl-")
        cfgp = pathlib.Path(tmp) / "config.yaml"
        cfgp.write_text(yaml.safe_dump(cfg, allow_unicode=True,
                                       sort_keys=False))
        proc = subprocess.Popen([str(BASE / "mihomo"), "-d", tmp,
                                 "-f", str(cfgp)],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            # wait until first listener accepts
            deadline = time.time() + 10
            while time.time() < deadline and proc.poll() is None:
                try:
                    socket.create_connection(("127.0.0.1", ports[0]),
                                             timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.2)
            if proc.poll() is not None:
                continue

            def fetch(item):
                p, port = item
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler(
                        {"http": f"http://127.0.0.1:{port}",
                         "https": f"http://127.0.0.1:{port}"}))
                req = urllib.request.Request(
                    DL_URL, headers={"User-Agent": "node-subs-test"})
                start = time.time()
                got = 0
                try:
                    with opener.open(req, timeout=DL_TIMEOUT) as r:
                        while time.time() - start < DL_TIMEOUT:
                            chunk = r.read(65536)
                            if not chunk:
                                break
                            got += len(chunk)
                except Exception:
                    pass
                elapsed = max(time.time() - start, 0.01)
                return p["name"], got, got / elapsed

            with concurrent.futures.ThreadPoolExecutor(DL_BATCH) as ex:
                for name, got, bps in ex.map(fetch, zip(batch, ports)):
                    if got >= DL_MIN_BYTES and bps >= DL_MIN_BPS:
                        speeds[name] = int(bps)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
    return speeds


GP_API = "https://api.globalping.io/v1/measurements"

def cn_tcp_ms(proxies, limit_each=1):
    """China-side TCP reachability via Globalping CN probes.

    HTTP measurement to server:port; timings.tcp is set only if the TCP
    handshake completed from China (blocked IPs time out with tcp=None).
    Returns {name: tcp_ms}. Unauthenticated rate limit ~250 probes/hour,
    so callers cap the candidate count and use 1 probe per node.
    """
    def submit(p):
        body = {"type": "http", "target": str(p["server"]),
                "locations": [{"country": "CN"}], "limit": limit_each,
                "measurementOptions": {"port": int(p["port"]),
                                       "protocol": "HTTP",
                                       "request": {"path": "/"}}}
        req = urllib.request.Request(
            GP_API, data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json",
                     "User-Agent": "node-subs-test"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return p["name"], json.loads(r.read()).get("id")
        except Exception:
            return p["name"], None

    def fetch(item):
        name, mid = item
        if not mid:
            return name, None
        deadline = time.time() + 90
        while time.time() < deadline:
            try:
                req = urllib.request.Request(
                    f"{GP_API}/{mid}",
                    headers={"User-Agent": "node-subs-test"})
                with urllib.request.urlopen(req, timeout=30) as r:
                    m = json.loads(r.read())
            except Exception:
                time.sleep(3); continue
            if m.get("status") == "finished":
                ms = [res["result"].get("timings", {}).get("tcp")
                      for res in m.get("results", [])]
                ms = [x for x in ms if isinstance(x, (int, float))]
                return name, (min(ms) if ms else None)
            time.sleep(3)
        return name, None

    # Batches of 25, 4 batches in parallel (was serial ~10 batches x 15s).
    # Same total probe count, so the ~250/hour unauthenticated limit is
    # unchanged; only the wall-clock shrinks.
    def run_batch(batch):
        with concurrent.futures.ThreadPoolExecutor(10) as ex:
            submitted = list(ex.map(submit, batch))
        # Submission failure (e.g. Globalping 429 rate limit) is NOT
        # evidence the node is unreachable from China; keep those names
        # apart so the cache never poisons them as dead for 2h.
        submit_failed = {name for name, mid in submitted if not mid}
        got = {}
        with concurrent.futures.ThreadPoolExecutor(25) as ex:
            for name, ms in ex.map(fetch, submitted):
                if ms is not None:
                    got[name] = ms
        return got, submit_failed

    batches = [proxies[i:i + 25] for i in range(0, len(proxies), 25)]
    out, failed = {}, set()
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        for got, submit_failed in ex.map(run_batch, batches):
            out.update(got)
            failed |= submit_failed
    return out, failed


def load_cn_cache():
    try:
        return json.loads((BASE / "cn-cache.json").read_text())
    except Exception:
        return {}


def cn_tcp_ms_cached(proxies, max_fresh=240):
    """cn_tcp_ms with a 2h on-disk cache keyed by server:port.

    Stage 2's pool is a superset of stage 1's, so most candidates were
    already probed minutes earlier; reusing those (reachable or not)
    keeps total probes near one stage's worth. Fresh probing is capped
    at max_fresh (Globalping unauthenticated limit ~250/hour per runner
    IP; each Actions run is a fresh IP, stage1/stage2 are separate
    runs): candidates are ordered known-good first, then by delay, so
    the fresh budget goes to the best unprobed nodes and the rest stay
    unknown (excluded this run, not cached as dead).
    Returns (got, probed, fresh_skipped).
    """
    cache_path = BASE / "cn-cache.json"
    cache = load_cn_cache()
    now = time.time()
    key = lambda p: f"{p['server']}:{p['port']}"
    got, todo = {}, []
    for p in proxies:
        ent = cache.get(key(p))
        if ent and now - ent.get("ts", 0) < 7200:
            if ent.get("ms") is not None:
                got[p["name"]] = ent["ms"]
        else:
            todo.append(p)
    fresh_skipped = max(0, len(todo) - max_fresh)
    todo = todo[:max_fresh]
    if todo:
        fresh, submit_failed = cn_tcp_ms(todo)
        for p in todo:
            if p["name"] in submit_failed:
                continue  # rate-limited etc.: unknown, do not cache
            cache[key(p)] = {"ms": fresh.get(p["name"]), "ts": now}
        got.update(fresh)
        cache = {k: v for k, v in cache.items()
                 if now - v.get("ts", 0) < 86400}
        try:
            cache_path.write_text(json.dumps(cache))
        except Exception:
            pass
    return got, len(todo), fresh_skipped


def main():
    clash = yaml.safe_load((BASE / "clash.yaml").read_text())
    proxies = [p for p in (clash.get("proxies") or []) if p.get("type") not in DROP_TYPES]
    testable = [p for p in proxies if p.get("type") not in UNTESTED_TYPES]
    untested = [p for p in proxies if p.get("type") in UNTESTED_TYPES]

    delays, unsupported, delay_round1 = delay_test(testable)
    passed = [p for p in testable if p["name"] in delays]
    passed.sort(key=lambda p: delays[p["name"]])
    passed_all = len(passed)
    keep = keep_count()
    # China-side filter: US delay-passed nodes are often unreachable from
    # China. CN reachability is the real bottleneck (2026-12-25 funnel:
    # 6464 deduped -> 3075 delay-passed -> 450 candidates -> 95 CN
    # reachable -> 87 kept -> user ~30 usable). Sampling that day:
    # 24 cached-unreachable retested with 3 CN probes each, 0 became
    # reachable (17 valid measurements), so the probe is not
    # false-killing; most delay-passed nodes really are unreachable
    # from China. The lever is candidate count: the old 450 cap was
    # partly eaten by nodes already cached as unreachable (they occupy
    # a candidate slot but add nothing), and 3075-450 delay-passed
    # nodes were never CN-checked at all. Now: cached-unreachable are
    # excluded from selection, cap is 900 (known-good from cache are
    # free; fresh probing capped at 240/run for the Globalping
    # unauthenticated ~250/hour limit). anytls is TCP too, CN-check it.
    cand_cap = min(900, max(600, int(keep * 4.5)))
    anytls = [p for p in untested if p.get("type") == "anytls"]
    # Diversity: resolve subnet keys once for everything that could be
    # kept, pre-cap CN candidates per /24 (so one provider batch cannot
    # eat the whole probe budget), then cap the final keep at 5 per /24.
    keys = subnet_keys(proxies)
    # Prefer candidates already known CN-reachable from the probe cache:
    # fresh probes are rate-limited (~250/hour), so spending the
    # candidate budget on known-good nodes fills the keep target even
    # when new probing is throttled.
    cache = load_cn_cache()
    now = time.time()
    def cache_ent(p):
        ent = cache.get(f"{p['server']}:{p['port']}")
        return ent if ent and now - ent.get("ts", 0) < 7200 else None
    def cached_reachable(p):
        ent = cache_ent(p)
        return bool(ent and ent.get("ms") is not None)
    def cached_unreachable(p):
        ent = cache_ent(p)
        return bool(ent and ent.get("ms") is None)
    ranked = sorted((p for p in passed if not cached_unreachable(p)),
                    key=lambda p: (not cached_reachable(p),
                                   delays[p["name"]]))
    candidates, _ = diverse_take(ranked, cand_cap, keys,
                                 max_per=CAND_MAX_PER_SUBNET)
    # Rescue known CN-reachable nodes that failed this run's delay
    # double-test or the candidate diversity cap: cache held 192
    # reachable server:ports on 2026-12-25 but only 95 reached the
    # candidate list, while 240 fresh probes beyond the old top-450
    # yielded 0 new reachable -- CN reachability is concentrated in
    # the low-delay head, so expanding fresh probing does not help,
    # but rescuing known-good nodes might. They still must pass the
    # real download test below, so dead ones are filtered there.
    cand_names = {p["name"] for p in candidates}
    rescue = [p for p in testable
              if p["name"] not in cand_names and cached_reachable(p)]
    candidates = candidates + rescue + [p for p in anytls
                                        if not cached_unreachable(p)]
    excluded_cached_null = sum(1 for p in passed
                               if cached_unreachable(p))
    cn, probed, fresh_skipped = cn_tcp_ms_cached(candidates) \
        if candidates else ({}, 0, 0)
    cn_ok = [p for p in candidates if p["name"] in cn]
    # Real download test on CN-reachable testable candidates (anytls
    # stays CN-checked-only as before). Rank survivors by throughput.
    dl_pool = [p for p in cn_ok if p.get("type") not in UNTESTED_TYPES]
    speeds = download_test(dl_pool) if len(cn_ok) >= 20 else {}
    dl_ok = [p for p in dl_pool if p["name"] in speeds]
    dl_ok.sort(key=lambda p: -speeds[p["name"]])
    if len(dl_ok) >= 20:
        passed, counts = diverse_take(dl_ok, keep, keys)
        # anytls kept only if CN-reachable (still download-untested)
        rest_untested = [p for p in untested if p.get("type") != "anytls"
                         or p["name"] in cn] \
            + [p for p in testable if p["name"] in unsupported]
    elif len(cn_ok) >= 20:
        # Download test env problem (e.g. speed endpoint blocked):
        # fall back to CN ranking rather than publish a tiny list.
        cn_ok.sort(key=lambda p: cn[p["name"]])
        passed, counts = diverse_take(
            [p for p in cn_ok if p.get("type") not in UNTESTED_TYPES],
            keep, keys)
        rest_untested = [p for p in untested if p.get("type") != "anytls"
                         or p["name"] in cn] \
            + [p for p in testable if p["name"] in unsupported]
    else:
        # Globalping unavailable/rate-limited: fall back to delay ranking
        passed, counts = diverse_take(passed, keep, keys)
        rest_untested = untested \
            + [p for p in testable if p["name"] in unsupported]
    # Untested nodes share the same per-/24 cap as the tested keep.
    kept_untested, counts = diverse_take(rest_untested, len(rest_untested),
                                         keys, counts=counts)
    kept = passed + kept_untested

    summary = {"keep_target": keep, "before": len(proxies),
               "tested": len(testable),
               "passed_all": passed_all, "cn_candidates": len(candidates),
               "cn_probed": probed, "cn_fresh_skipped": fresh_skipped,
               "cn_cached_unreachable_excluded": excluded_cached_null,
               "cn_rescued_cached_reachable": len(rescue),
               "cn_reachable": len(cn_ok),
               "delay_round1": delay_round1,
               "dl_tested": len(dl_pool), "dl_passed": len(dl_ok),
               "passed": len(passed),
               "untested_kept": len(kept_untested),
               "kept": len(kept),
               "distinct_subnets": len(counts),
               "max_per_subnet": max(counts.values()) if counts else 0,
               "by_proto": dict(Counter(p.get("type") for p in kept))}
    if len(passed) == 0 and len(testable) >= 50:
        print(json.dumps({**summary, "error": "all_failed_env_blocked"}))
        sys.exit(3)
    if len(kept) < 20:
        print(json.dumps({**summary, "error": "too_few_kept"}))
        sys.exit(2)

    names = [p["name"] for p in kept]
    clash["proxies"] = kept
    clash["proxy-groups"] = [
        {"name": "节点选择", "type": "select",
         "proxies": ["自动选择", "DIRECT"] + names},
        {"name": "自动选择", "type": "url-test", "proxies": names,
         "url": TEST_URL, "interval": 300},
    ]
    clash.setdefault("rules", ["MATCH,节点选择"])
    (BASE / "clash.yaml").write_text(
        yaml.safe_dump(clash, allow_unicode=True, sort_keys=False))

    raw = base64.b64decode((BASE / "v2.txt").read_text()).decode(errors="ignore")
    keep_names = set(names)
    # order v2 lines by kept order (delay-sorted), matched by node name
    by_name = {}
    for line in raw.splitlines():
        line = line.strip()
        if "://" in line:
            by_name.setdefault(v2_name(line), line)
    v2_lines = [by_name[n] for n in names if n in by_name]
    if len(v2_lines) < 20:
        print(json.dumps({**summary, "error": "v2_match_too_few",
                          "v2_kept": len(v2_lines)}))
        sys.exit(2)
    (BASE / "v2.txt").write_text(
        base64.b64encode("\n".join(v2_lines).encode()).decode())
    summary["v2_kept"] = len(v2_lines)
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
