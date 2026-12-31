#!/usr/bin/env python3
"""Real delay-test nodes in clash.yaml via a local mihomo instance and
rewrite clash.yaml + v2.txt keeping only working nodes.

Runs in GitHub Actions (full internet egress). The local VM cannot reach
node servers, so testing must happen here.

Keep rules (user decision 2026-12-25: no speed testing, just keep
what connects -- the stricter double-delay + download-speed gates
kept only ~100 nodes and still only ~30 worked on the user's line,
so the extra gates cost count without buying accuracy):
- delay test ONCE (< 3000ms), then China-side TCP check via
  Globalping CN probes (itdog.cn POST is 405 from non-CN IPs, verified
  2026-12-24; check-host has no CN nodes). Keep = delay passed once
  AND CN TCP reachable (ranked by CN tcp ms), up to N. A two-tier
  keep-600 experiment (2026-12-26, delay-only nodes filling past the
  CN-reachable tier) gave the user 107 usable of 645 vs 104 of 215
  CN-filtered, so the user restored the CN-reachable-only gate with
  keep cap 300 the same day.
  N comes from $KEEP_NODES, else test-config.json {"keep": N} in the
  repo (push_subs.py --keep writes/pushes it before clash/v2, so each
  push filters to its own N), else 300. Two-stage updates: stage 1
  pool 600 keep 150 (fast publish), stage 2 all deduped nodes (~6000,
  delay test at concurrency 60/timeout 3s) keep up to 300.
  CN probe results are cached in cn-cache.json (committed by the
  workflow): unreachable for 2h, reachable for 24h (2026-12-25 the
  2h reachable TTL expired the known-good pool between runs and
  fresh probing beyond the low-delay head found ~0 new reachable,
  collapsing keep 100 -> 52; reachable evidence is kept a day,
  delay is still re-tested every run). Stage 2 reuses stage 1
  probes instead of doubling Globalping usage past its ~250/hour
  unauthenticated limit.
  US delay alone kept many nodes unreachable from China (user filtered
  140+ of 186), so CN reachability gates the keep (restored
  2026-12-26 after the two-tier experiment above).
- diversity cap: at most 8 kept nodes per /24 subnet (domain servers
  key by registrable domain -- resolving them collapses all
  CDN-fronted nodes into a few anycast /24s; IPv6 by /64).
  2026-12-25 one provider's same-/24 ss batch flooded
  the kept list and none of it worked for the user, so ranking alone
  is not enough -- force spread across subnets. CN candidates are
  pre-capped at 8 per /24 as well.
- pre-publish re-probe (2026-12-25): kept nodes
  are re-probed fresh with 1 Globalping CN probe per node (deduped
  by server:port) right before writing clash.yaml/v2.txt, and nodes
  whose re-probe TCP does not connect are dropped -- anytls included.
  The main CN
  check may rest on cache up to 24h old, so a node can pass on stale
  evidence and already be dead for the user (~127 kept, ~34 usable);
  the re-probe is the last fresh check. Submission failures (e.g.
  Globalping 429) are NOT treated as unreachable: those nodes stay,
  counted as reprobe_submit_failed, so a rate limit cannot gut the
  list. Re-probe results refresh cn-cache.json.
- anytls                           -> CN TCP check only
- http/https                       -> drop (2026-12-25: 44 of 107 kept
  were http; v2rayNG does not recognize http/https URIs and silently
  dropped them, so the user's v2 subscription showed only ~50 nodes.
  Excluding http from the keep entirely gives those slots to
  protocols the user's v2 client can actually use.)
- wireguard                        -> keep untested (UDP, cannot delay
  or CN-TCP test; user first said drop then immediately reversed on
  2026-12-24 because some WireGuard nodes show latency on their line.
  Exempt from the pre-publish TCP re-probe for the same reason.)
- proxy mihomo cannot load         -> keep untested
- everything else                  -> drop
- pinned.txt (repo root, user-supplied 2026-12-26, 30 vless):
  appended AFTER all filtering/re-probe, untested and unfiltered,
  deduped against the kept list (same type+server+port+credential
  already kept is not duplicated). Present in both clash.yaml and
  v2.txt every run, both stages.
Guards: if kept < 20, or if every tested node fails (environment problem),
exit non-zero without touching the files.
"""
import base64, concurrent.futures, ipaddress, json, os, pathlib, secrets
import socket, subprocess, sys, tempfile, time, urllib.parse, urllib.request
from collections import Counter

import yaml

# PyYAML safe_dump writes numeric-looking strings like REALITY short-id
# '050868' unquoted; Go YAML (mihomo) then reads an int and exits with
# "invalid REALITY short ID" (2026-12-31). Quote such strings.
import re as _re
class _QuotedDumper(yaml.SafeDumper):
    pass
def _repr_str(dumper, data):
    if _re.fullmatch(r'[+-]?(\d[\d_]*|0x[0-9a-fA-F_]+|0o[0-7_]+|\d+\.\d*([eE][+-]?\d+)?|\.\d+([eE][+-]?\d+)?|\d+[eE][+-]?\d+|\.inf|\.nan)', data, _re.I) \
            or data.lower() in ('true','false','yes','no','on','off','null','~',''):
        return dumper.represent_scalar('tag:yaml.org,2002:str', data, style="'")
    return dumper.represent_scalar('tag:yaml.org,2002:str', data)
_QuotedDumper.add_representer(str, _repr_str)
def yaml_dump(obj):
    return yaml.dump(obj, Dumper=_QuotedDumper, allow_unicode=True, sort_keys=False)

BASE = pathlib.Path(__file__).parent
UNTESTED_TYPES = {"anytls", "wireguard"}
DROP_TYPES = {"http", "https"}
TEST_URL = "http://www.gstatic.com/generate_204"


def keep_count():
    if os.environ.get("KEEP_NODES"):
        return int(os.environ["KEEP_NODES"])
    try:
        return int(json.loads((BASE / "test-config.json").read_text())["keep"])
    except Exception:
        return 300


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
    cfgp.write_text(yaml_dump(cfg))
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

        # Single round only (user 2026-12-25: just keep what connects,
        # no double-test gate).
        delays, unsupported = run_round(proxies)
        return delays, unsupported, len(delays)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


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


def _pinned_key(p):
    return (p.get("type"), str(p.get("server") or "").lower(),
            int(p.get("port") or 0),
            str(p.get("uuid") or p.get("password") or ""))


def load_pinned(kept):
    """Parse pinned.txt share URIs into clash proxy dicts.

    Returns (proxies, v2_lines): nodes not already in `kept`
    (deduped by type+server+port+credential, and within pinned.txt
    itself), with names made unique against kept names; v2_lines are
    the original URIs with the fragment rewritten to the final name
    so clash/v2 names match. Unparseable lines are skipped.
    """
    path = BASE / "pinned.txt"
    if not path.exists():
        return [], []
    seen = {_pinned_key(p) for p in kept}
    names = {p["name"] for p in kept}
    out, v2_lines = [], []
    for i, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
        line = line.strip()
        if "://" not in line:
            continue
        proto = line.split("://")[0].lower()
        u = urllib.parse.urlparse(line)
        try:
            port = u.port
        except ValueError:
            continue
        if not u.hostname or not port:
            continue
        q = dict(urllib.parse.parse_qsl(u.query))
        user = urllib.parse.unquote(u.username or "")
        name = urllib.parse.unquote(u.fragment or "") or f"pinned-{i}"
        if proto == "vless":
            e = {"name": name, "type": "vless", "server": u.hostname,
                 "port": port, "uuid": user,
                 "network": q.get("type", "tcp"),
                 "tls": q.get("security") in ("tls", "reality")}
            if q.get("sni"):
                e["servername"] = q["sni"]
            if q.get("flow"):
                e["flow"] = q["flow"]
            if q.get("security") == "reality":
                e["reality-opts"] = {"public-key": q.get("pbk", ""),
                                     "short-id": q.get("sid", "")}
            if q.get("fp"):
                e["client-fingerprint"] = q["fp"]
            if e["network"] == "ws":
                e["ws-opts"] = {"path": q.get("path", "/"),
                                "headers": {"Host": q.get("host", "")}}
            if e["network"] == "grpc":
                e["grpc-opts"] = {
                    "grpc-service-name": q.get("serviceName", "")}
        elif proto == "trojan":
            e = {"name": name, "type": "trojan", "server": u.hostname,
                 "port": port, "password": user}
            if q.get("sni"):
                e["sni"] = q["sni"]
        elif proto == "anytls":
            e = {"name": name, "type": "anytls", "server": u.hostname,
                 "port": port, "password": user}
            if q.get("sni"):
                e["sni"] = q["sni"]
        else:
            continue  # pinned.txt currently holds vless only
        key = _pinned_key(e)
        if key in seen:
            continue
        seen.add(key)
        base, j = name, 2
        while name in names:
            name = f"{base} #{j}"; j += 1
        names.add(name)
        e["name"] = name
        out.append(e)
        v2_lines.append(urllib.parse.urlunparse(
            u._replace(fragment=urllib.parse.quote(name))))
    return out, v2_lines


def load_cn_cache():
    try:
        return json.loads((BASE / "cn-cache.json").read_text())
    except Exception:
        return {}


def cn_tcp_ms_cached(proxies, max_fresh=240):
    """cn_tcp_ms with an on-disk cache keyed by server:port
    (reachable 24h, unreachable 2h).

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
        age = now - ent.get("ts", 0) if ent else None
        if ent and ent.get("ms") is not None and age < 86400:
            got[p["name"]] = ent["ms"]
        elif ent and ent.get("ms") is None and age < 7200:
            pass  # recently unreachable: excluded, do not re-probe yet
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

    delays, unsupported, delay_passed_count = delay_test(testable)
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
    cand_cap = min(1200, max(600, int(keep * 4)))
    anytls = [p for p in untested if p.get("type") == "anytls"]
    # Diversity: resolve subnet keys once for everything that could be
    # kept, pre-cap CN candidates per /24 (so one provider batch cannot
    # eat the whole probe budget), then cap the final keep at 8 per /24.
    keys = subnet_keys(proxies)
    # Prefer candidates already known CN-reachable from the probe cache:
    # fresh probes are rate-limited (~250/hour), so spending the
    # candidate budget on known-good nodes fills the keep target even
    # when new probing is throttled.
    cache = load_cn_cache()
    now = time.time()
    def cache_ent(p):
        ent = cache.get(f"{p['server']}:{p['port']}")
        if not ent:
            return None
        age = now - ent.get("ts", 0)
        ttl = 86400 if ent.get("ms") is not None else 7200
        return ent if age < ttl else None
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
    # Rescue known CN-reachable nodes that passed delay but missed
    # the candidate cap/diversity pre-cap: cache held 192 reachable
    # server:ports on 2026-12-25 but only 95 reached the candidate
    # list. Delay-failed nodes are NOT rescued -- keep condition is
    # delay-passed once AND CN reachable.
    cand_names = {p["name"] for p in candidates}
    rescue = [p for p in passed
              if p["name"] not in cand_names and cached_reachable(p)]
    candidates = candidates + rescue + [p for p in anytls
                                        if not cached_unreachable(p)]
    excluded_cached_null = sum(1 for p in passed
                               if cached_unreachable(p))
    # Fresh-probe budget: Globalping unauthenticated limit is ~250
    # probes/hour per runner IP, and the pre-publish re-probe below
    # needs ~1 fresh probe per kept node from the SAME budget. First
    # re-probe run (2026-12-25) let the main check spend 240 fresh,
    # so 106 of 116 re-probe submissions were rate-limited and the
    # gate did almost nothing. Cap main fresh probing at 100 and
    # reserve the rest for the re-probe, which is the deciding gate;
    # candidates are known-good-first, so 100 fresh still explores.
    cn, probed, fresh_skipped = cn_tcp_ms_cached(candidates,
                                                 max_fresh=100) \
        if candidates else ({}, 0, 0)
    cn_ok = [p for p in candidates if p["name"] in cn]
    # CN-reachable-only keep (restored 2026-12-26, keep cap 300):
    # delay passed + CN TCP reachable, ranked by CN tcp ms, /24 cap.
    # No delay-only second tier filling past the CN gate.
    cn_ok.sort(key=lambda p: cn[p["name"]])
    tier1 = [p for p in cn_ok if p.get("type") not in UNTESTED_TYPES]
    passed, counts = diverse_take(tier1, keep, keys)
    cn_tier_kept = len(passed)
    # anytls kept only if CN-reachable (existing untested rule);
    # wireguard + mihomo-unsupported kept untested on top.
    rest_untested = [p for p in untested if p.get("type") != "anytls"
                     or p["name"] in cn] \
        + [p for p in testable if p["name"] in unsupported]
    # Untested nodes share the same per-/24 cap as the tested keep.
    kept_untested, counts = diverse_take(rest_untested, len(rest_untested),
                                         keys, counts=counts)
    kept = passed + kept_untested

    # Pre-publish re-probe: fresh 1 CN probe per kept node (anytls and
    # untested included, wireguard exempt -- UDP has no TCP to probe
    # and a TCP failure would say nothing about it), drop nodes whose
    # TCP does not connect now.
    # The main CN check can be cache evidence up to 24h old; this is
    # the last fresh gate before publishing. Deduped by server:port so
    # nodes sharing an endpoint cost one probe. Submission failures
    # (rate limit etc.) keep the node -- unknown is not unreachable.
    kept_before_reprobe = len(kept)
    reprobe_removed = reprobe_submit_failed = reprobe_probed = 0
    if kept:
        passed_names = {p["name"] for p in passed}
        uniq = {}
        for p in kept:
            if p.get("type") == "wireguard":
                continue  # UDP: kept untested, no TCP re-probe, no cache entry
            uniq.setdefault(f"{p['server']}:{p['port']}", p)
        endpoints = list(uniq.values())
        fresh, submit_failed = cn_tcp_ms(endpoints, limit_each=1)
        reprobe_submit_failed = len(submit_failed)
        reprobe_probed = len(endpoints) - reprobe_submit_failed
        failed_keys = {k for k, p in uniq.items()
                       if p["name"] in submit_failed}
        ok_keys = {k for k, p in uniq.items() if p["name"] in fresh}
        survivors = []
        for p in kept:
            k = f"{p['server']}:{p['port']}"
            if (p.get("type") == "wireguard" or k not in uniq
                    or k in ok_keys or k in failed_keys):
                survivors.append(p)
            else:
                reprobe_removed += 1
        kept = survivors
        passed = [p for p in kept if p["name"] in passed_names]
        kept_untested = [p for p in kept if p["name"] not in passed_names]
        counts = Counter(keys.get(p["name"],
                                  f"host:{p.get('server')}") for p in kept)
        # Refresh the CN cache with this fresh evidence.
        cache = load_cn_cache()
        ts = time.time()
        for k, p in uniq.items():
            if p["name"] in submit_failed:
                continue
            cache[k] = {"ms": fresh.get(p["name"]), "ts": ts}
        cache = {k: v for k, v in cache.items()
                 if ts - v.get("ts", 0) < 86400}
        try:
            (BASE / "cn-cache.json").write_text(json.dumps(cache))
        except Exception:
            pass

    # Pinned nodes: appended untested/unfiltered (user-supplied,
    # 2026-12-26), deduped against the filtered keep.
    pinned, pinned_v2 = load_pinned(kept)
    kept = kept + pinned
    if pinned:
        counts = Counter(keys.get(p["name"],
                                  f"host:{p.get('server')}") for p in kept)

    summary = {"keep_target": keep, "before": len(proxies),
               "pinned_added": len(pinned),
               "kept_before_reprobe": kept_before_reprobe,
               "reprobe_probed": reprobe_probed,
               "reprobe_removed": reprobe_removed,
               "reprobe_submit_failed": reprobe_submit_failed,
               "tested": len(testable),
               "passed_all": passed_all, "cn_candidates": len(candidates),
               "cn_probed": probed, "cn_fresh_skipped": fresh_skipped,
               "cn_cached_unreachable_excluded": excluded_cached_null,
               "cn_rescued_cached_reachable": len(rescue),
               "cn_reachable": len(cn_ok),
               "cn_tier_kept": cn_tier_kept,
               "delay_passed": delay_passed_count,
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
        yaml_dump(clash))

    raw = base64.b64decode((BASE / "v2.txt").read_text()).decode(errors="ignore")
    keep_names = set(names)
    # order v2 lines by kept order (delay-sorted), matched by node name
    by_name = {}
    for line in raw.splitlines():
        line = line.strip()
        if "://" in line:
            by_name.setdefault(v2_name(line), line)
    v2_lines = [by_name[n] for n in names if n in by_name] + pinned_v2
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
