#!/usr/bin/env python3
"""Real delay-test nodes in clash.yaml via a local mihomo instance and
rewrite clash.yaml + v2.txt keeping only working nodes.

Runs in GitHub Actions (full internet egress). The local VM cannot reach
node servers, so testing must happen here.

Keep rules:
- delay test success and < 3000ms, then China-side TCP check via
  Globalping CN probes (itdog.cn POST is 405 from non-CN IPs, verified
  2026-12-24; check-host has no CN nodes) -> keep best 150 by CN tcp ms.
  US delay alone kept many nodes unreachable from China (user filtered
  140+ of 186), so CN reachability is the deciding filter.
- anytls                           -> CN TCP check only
- wireguard                        -> drop (UDP, untestable, user asked to remove 2026-12-24)
- proxy mihomo cannot load         -> keep untested
- everything else                  -> drop
Guards: if kept < 20, or if every tested node fails (environment problem),
exit non-zero without touching the files.
"""
import base64, concurrent.futures, json, pathlib, secrets, socket
import subprocess, sys, tempfile, time, urllib.parse, urllib.request

import yaml

BASE = pathlib.Path(__file__).parent
UNTESTED_TYPES = {"anytls"}
DROP_TYPES = {"wireguard"}
TEST_URL = "http://www.gstatic.com/generate_204"


def v2_name(line):
    if line.startswith("vmess://"):
        s = line[8:].strip()
        s += "=" * (-len(s) % 4)
        try:
            return json.loads(base64.b64decode(s)).get("ps", "")
        except Exception:
            return ""
    return urllib.parse.unquote(urllib.parse.urlparse(line).fragment or "")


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

        delays, unsupported = {}, set()
        with concurrent.futures.ThreadPoolExecutor(60) as ex:
            for name, d, err in ex.map(delay, proxies):
                if d is not None:
                    delays[name] = d
                elif err == "unsupported":
                    unsupported.add(name)
        return delays, unsupported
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
        got = {}
        with concurrent.futures.ThreadPoolExecutor(25) as ex:
            for name, ms in ex.map(fetch, submitted):
                if ms is not None:
                    got[name] = ms
        return got

    batches = [proxies[i:i + 25] for i in range(0, len(proxies), 25)]
    out = {}
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        for got in ex.map(run_batch, batches):
            out.update(got)
    return out


def main():
    clash = yaml.safe_load((BASE / "clash.yaml").read_text())
    proxies = [p for p in (clash.get("proxies") or []) if p.get("type") not in DROP_TYPES]
    testable = [p for p in proxies if p.get("type") not in UNTESTED_TYPES]
    untested = [p for p in proxies if p.get("type") in UNTESTED_TYPES]

    delays, unsupported = delay_test(testable)
    passed = [p for p in testable if p["name"] in delays]
    passed.sort(key=lambda p: delays[p["name"]])
    passed_all = len(passed)
    # China-side filter: US delay-passed nodes are often unreachable from
    # China. Cap candidates at 220 (Globalping unauthenticated limit).
    # anytls is TCP too, so CN-check it as well.
    anytls = [p for p in untested if p.get("type") == "anytls"]
    candidates = passed[:220] + anytls
    cn = cn_tcp_ms(candidates) if candidates else {}
    cn_ok = [p for p in candidates if p["name"] in cn]
    if len(cn_ok) >= 20:
        cn_ok.sort(key=lambda p: cn[p["name"]])
        passed = cn_ok[:150]
        kept_untested = [p for p in untested if p.get("type") != "anytls"] \
            + [p for p in testable if p["name"] in unsupported]
    else:
        # Globalping unavailable/rate-limited: fall back to delay ranking
        passed = passed[:150]
        kept_untested = untested \
            + [p for p in testable if p["name"] in unsupported]
    kept = passed + kept_untested

    summary = {"before": len(proxies), "tested": len(testable),
               "passed_all": passed_all, "cn_candidates": len(candidates),
               "cn_reachable": len(cn_ok), "passed": len(passed),
               "untested_kept": len(kept_untested),
               "kept": len(kept)}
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
