#!/usr/bin/env python3
"""Hourly job: fetch public node lists -> de-duplicate -> test with real cores -> group by exit country.

Output (in --out):
  nodes.json          everything the Android app needs
  sub/<CC>.txt        base64 subscription per country (works in v2rayNG / NekoBox / sing-box etc.)
  sub/all.txt         base64 subscription with every working node
  sub/residential.txt base64, residential/isp exits only (all countries)
  sub/<CC>-residential.txt  same, per country
  vpngate-residential.yaml  Mihomo (OpenVPN) residential/isp, every country
  vpngate-jp-kr.yaml / vpngate-jp.yaml / vpngate-kr.yaml  JP/KR subsets
  README.md           summary table
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import datetime
import hashlib
import json
import os
import random
import re
import socket
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import clash  # noqa: E402
import extra  # noqa: E402
import iptype  # noqa: E402
import mihomo  # noqa: E402
import singbox  # noqa: E402
from parse import clean_link, extract_links, node_key, parse_link  # noqa: E402

ENV = os.environ.get
MAX_PER_PROTOCOL = int(ENV("MAX_PER_PROTOCOL", "1000000"))  # no sampling: test everything reachable
# No caps by default: include every node that can possibly be included.
# (Tradeoff: nodes.json grows; set these env vars to re-cap if it ever hurts.)
PER_COUNTRY = int(ENV("PER_COUNTRY", "1000000"))
PER_EXIT_IP = int(ENV("PER_EXIT_IP", "1000000"))
# VPN Gate: 0 = every server each source lists, all countries, no filtering.
# Each source is a different ~98-row rolling window (official API, official
# mirrors, GitHub CSV mirrors), plus a capped slice of the 7-day pool, so
# after remote-level de-duplication expect ~600-680 unique OpenVPN servers
# per run. The single existing "ovpn" workflow runner tests them in batches
# of 100 (warmup 20s + 2x20s probes, worst ~110s per batch), i.e. worst
# ~13 minutes, inside the 20-minute job timeout. OVPN_SHARDS therefore
# defaults to 1 so no workflow-file change is needed: prepare writes
# shard-ovpn.json, matching the existing matrix entry. If the load ever
# hurts, lower VPNGATE_POOL_LIMIT / VPNGATE_MIRRORS_MAX, set VPNGATE_LIMIT
# to keep only the best-scored per CSV source, or raise OVPN_SHARDS together
# with ovpnN matrix entries in the workflow (prepare then writes
# shard-ovpn0.json, shard-ovpn1.json, ...).
VPNGATE_LIMIT = int(ENV("VPNGATE_LIMIT", "0"))
VPNGATE_POOL_LIMIT = int(ENV("VPNGATE_POOL_LIMIT", "200"))
VPNGATE_POOL_MAX_AGE_H = float(ENV("VPNGATE_POOL_MAX_AGE_H", "6"))
VPNGATE_MIRRORS_MAX = int(ENV("VPNGATE_MIRRORS_MAX", "8"))
OVPN_SHARDS = int(ENV("OVPN_SHARDS", "1"))  # parallel OpenVPN test runners
TEST_TIMEOUT = int(ENV("TEST_TIMEOUT", "10"))
TEST_CONCURRENCY = int(ENV("TEST_CONCURRENCY", "128"))
TCP_PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks", "anytls", "naive", "socks", "http", "snell", "ssh"}
# Countries to collect as many nodes as possible for: every candidate whose server IP is located there gets tested.
# JP/KR are always priority (residential-IP focus) and are unioned in code, so
# they stay priority even when the workflow env PRIORITY_COUNTRIES lists only
# the other countries; the env var still adds any further countries.
PRIORITY_COUNTRIES = {c.strip().upper() for c in ENV(
    "PRIORITY_COUNTRIES", "PH,IN,TR,AR,KZ,KH,BT,MO").split(",") if c.strip()} | {"JP", "KR"}
PRIORITY_MAX = int(ENV("PRIORITY_MAX", "1000000"))
SHARDS = int(ENV("SHARDS", "12"))
# node -> WARP chain tests: protocols that can carry WireGuard's UDP, and how many to try per shard
CHAIN_PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "hysteria", "tuic", "anytls",
                   "naive", "socks", "wireguard", "openvpn"}
CHAIN_PER_ACCOUNT = int(ENV("CHAIN_PER_ACCOUNT", "6"))  # chains tested per WARP account per run
# countries whose nodes get their WARP chain tested first and in full (for finding WARP exits there)
FOCUS_WARP = {c.strip().upper() for c in ENV("FOCUS_WARP", "PH").split(",") if c.strip()}
CHAIN_BUDGET = int(ENV("CHAIN_BUDGET", "150"))  # seconds per shard
GEOIP_DB = ENV("GEOIP_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "Country.mmdb"))


def read_sources(paths: list[str]) -> list[tuple[str, str]]:
    out = []
    for path in paths:
        if not os.path.exists(path):
            continue
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if parts[0] in ("vpngate", "vpngatemirrors", "vpngatepool", "ovpn", "warp",
                            "socks5", "http", "https", "scrape5", "scrapeh") and len(parts) >= 2:
                out.append((parts[0], parts[1]))
            elif parts[0].startswith(("http://", "https://", "file://")):
                out.append(("sub", parts[0]))
    return list(dict.fromkeys(out))


PLAIN_LISTS = {"socks5": "socks5", "http": "http", "https": "https"}


def nodes_from_text(text: str, plain_scheme: str | None = None) -> list[dict]:
    """Every node found in one fetched source: share links, Clash YAML, or a plain host:port list."""
    if plain_scheme:
        links = []
        for line in text.splitlines():
            line = line.strip().split()[0] if line.strip() else ""
            if not line or line.startswith("#"):
                continue
            links.append(line if "://" in line else f"{plain_scheme}://{line}")
        found = [parse_link(x) for x in links]
        return [n for n in found if n]
    found = [parse_link(x) for x in extract_links(text)]
    return [n for n in found if n] + clash.nodes_from_yaml(text)


SCRAPE_LISTS = {"scrape5": "socks5", "scrapeh": "http"}


def fetch_all(sources: list[tuple[str, str]]) -> tuple[list[dict], list[dict], list[dict]]:
    jobs = [(u, None) for k, u in sources if k == "sub"] + \
           [(u, PLAIN_LISTS[k]) for k, u in sources if k in PLAIN_LISTS]
    scrape_jobs = [(u, SCRAPE_LISTS[k]) for k, u in sources if k in SCRAPE_LISTS]

    def get(job):
        url, scheme = job
        try:
            return url, nodes_from_text(extra.http_get(url), scheme)
        except Exception as e:  # noqa: BLE001
            return url, e

    def get_scrape(job):
        url, scheme = job
        try:
            found = [parse_link(x) for x in extra.scrape_proxies(url, scheme)]
            return url, [n for n in found if n]
        except Exception as e:  # noqa: BLE001
            return url, e

    proxies: dict[str, dict] = {}
    with ThreadPoolExecutor(16) as pool:
        for url, res in list(pool.map(get, jobs)) + list(pool.map(get_scrape, scrape_jobs)):
            if isinstance(res, Exception):
                print(f"  ! {url}: {res}")
                continue
            print(f"  {len(res):6d}  {url}")
            for node in res:
                proxies.setdefault(node_key(node), node)

    ovpn: list[dict] = []
    warp: list[dict] = []
    for kind, val in sources:
        try:
            if kind == "vpngate":
                got = extra.vpngate(val, VPNGATE_LIMIT)  # all countries, uncapped by default
                print(f"  {len(got):6d}  {val} (OpenVPN)")
                ovpn += got
            elif kind == "vpngatemirrors":
                got = extra.vpngate_mirrors(val, VPNGATE_MIRRORS_MAX, VPNGATE_LIMIT)
                print(f"  {len(got):6d}  {val} (OpenVPN mirrors)")
                ovpn += got
            elif kind == "vpngatepool":
                got = extra.vpngate_pool(val, VPNGATE_POOL_LIMIT, VPNGATE_POOL_MAX_AGE_H)
                print(f"  {len(got):6d}  {val} (OpenVPN pool)")
                ovpn += got
            elif kind == "ovpn":
                ovpn += extra.ovpn_url(val)
            elif kind == "warp":
                got = extra.warp_accounts(int(val))
                print(f"  {len(got):6d}  Cloudflare WARP (WireGuard)")
                warp += got
        except Exception as e:  # noqa: BLE001
            print(f"  ! {kind} {val}: {e}")
    deduped = extra.dedupe_ovpn(ovpn)  # same remote from several windows tested once
    if len(deduped) != len(ovpn):
        print(f"  OpenVPN de-duplicated by remote: {len(ovpn)} -> {len(deduped)}")
    return list(proxies.values()), deduped, warp


def _server_host(n: dict) -> str:
    c = n["config"]
    if c.get("type") == "wireguard":
        return c["peers"][0]["address"]
    if "server" in c:
        return c["server"]
    return c["servers"][0]["server"]  # openvpn-client with several remotes


def geo_hint(nodes: list[dict]) -> None:
    """Resolve server names and look up their country (a hint: CDN-fronted nodes may exit elsewhere)."""
    try:
        import maxminddb
        reader = maxminddb.open_database(GEOIP_DB)
    except Exception as e:  # noqa: BLE001
        print(f"  ! GeoIP database unavailable ({e}); country priority disabled")
        return
    hosts = sorted({_server_host(n) for n in nodes})

    async def resolve_all():
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(256))
        sem = asyncio.Semaphore(512)

        async def one(h):
            async with sem:
                try:
                    infos = await asyncio.wait_for(loop.getaddrinfo(h, None), 5)
                    return h, infos[0][4][0]
                except Exception:  # noqa: BLE001
                    return h, None
        return dict(await asyncio.gather(*(one(h) for h in hosts)))

    addr = asyncio.run(resolve_all())
    for n in nodes:
        ip = addr.get(_server_host(n))
        cc = None
        if ip:
            try:
                rec = reader.get(ip) or {}
                cc = (rec.get("country") or rec.get("registered_country") or {}).get("iso_code")
            except ValueError:
                pass
        n["geo_hint"] = cc
    counts = Counter(n["geo_hint"] for n in nodes if n["geo_hint"] in PRIORITY_COUNTRIES)
    print("  priority candidates by server location: " +
          (", ".join(f"{k} {v}" for k, v in counts.most_common()) or "none"))


def cap_per_protocol(nodes: list[dict]) -> list[dict]:
    """Test every candidate in a priority country, then a random sample of the rest."""
    priority = [n for n in nodes if n.get("geo_hint") in PRIORITY_COUNTRIES]
    random.shuffle(priority)
    priority = priority[:PRIORITY_MAX]
    chosen = {id(n) for n in priority}
    by = defaultdict(list)
    for n in nodes:
        if id(n) not in chosen:
            by[n["protocol"]].append(n)
    out = list(priority)
    for proto, items in by.items():
        random.shuffle(items)
        out += items[:MAX_PER_PROTOCOL]
        print(f"  {proto:10s} {len(items):6d} others -> testing {min(len(items), MAX_PER_PROTOCOL)}")
    print(f"  priority countries ({','.join(sorted(PRIORITY_COUNTRIES))}): testing {len(priority)}")
    return out


async def _tcp_ok(host: str, port: int, sem: asyncio.Semaphore) -> bool:
    async with sem:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), 3)
            w.close()
            return True
        except Exception:  # noqa: BLE001
            return False


async def _dns_ok(host: str, sem: asyncio.Semaphore) -> bool:
    async with sem:
        try:
            await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host, None), 4)
            return True
        except Exception:  # noqa: BLE001
            return False


def prefilter(nodes: list[dict]) -> list[dict]:
    """Cheap reachability check so the expensive proxy test only sees plausible servers."""
    async def run():
        sem = asyncio.Semaphore(int(ENV("PREFILTER_CONCURRENCY", "1500")))
        tasks = []
        for n in nodes:
            c = n["config"]
            if n["protocol"] in TCP_PROTOCOLS:
                tasks.append(_tcp_ok(c["server"], c["server_port"], sem))
            else:
                tasks.append(_dns_ok(_server_host(n), sem))
        return await asyncio.gather(*tasks)

    flags = asyncio.run(run())
    return [n for n, ok in zip(nodes, flags) if ok]


def finalize(alive: list[dict]) -> list[dict]:
    alive.sort(key=lambda n: n.get("latency") or 99999)
    per_ip: Counter = Counter()
    per_country: Counter = Counter()
    out = []
    for n in alive:
        ip = n.get("exit_ip")
        if ip and per_ip[ip] >= PER_EXIT_IP and not n.get("warp_cc"):  # keep every WARP-capable node
            continue
        if per_country[n["country"]] >= PER_COUNTRY:
            continue
        per_ip[ip] += 1
        per_country[n["country"]] += 1
        out.append(n)
    return out


def annotate_ip_types(nodes: list[dict]) -> None:
    """Attach ip_type (dc / residential / isp / mobile) and ISP name based on the exit IP."""
    print("== IP type")
    for n in nodes:
        if n.get("warp"):
            n["ip_type"], n["isp"] = "dc", "Cloudflare WARP"
    todo = [n["exit_ip"] for n in nodes if n.get("exit_ip") and "ip_type" not in n]
    # VPN Gate volunteers run servers on home/office lines: hint iptype so
    # they classify residential (hosting/DC checks still win inside).
    hints = {n["exit_ip"]: "vpngate" for n in nodes
             if n.get("exit_ip") and n.get("protocol") == "openvpn" and n.get("ovpn")}
    info = iptype.classify(todo, hints)
    for n in nodes:
        got = info.get(n.get("exit_ip", ""), {})
        if "ip_type" not in n:
            n["ip_type"] = got.get("ip_type", "unknown")
            n["isp"] = got.get("isp", "")
        # the exit IP's registered country is finer-grained than Cloudflare's colo for rare countries
        # (validate: ip-api is plain HTTP on the free tier, so a spoofed
        # reply must not inject values like "WARP"/"MINE" as a country)
        cc = got.get("cc") or ""
        if re.fullmatch(r"[A-Z]{2}", cc):
            n["country"] = cc
    print("   " + ", ".join(f"{k} {v}" for k, v in Counter(n["ip_type"] for n in nodes).most_common()))


def write_output(nodes: list[dict], out_dir: str, stats: dict) -> None:
    os.makedirs(os.path.join(out_dir, "sub"), exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    seq = Counter()
    records = []
    for n in nodes:
        cc = n["country"]
        seq[cc] += 1
        nid = node_key(n)
        rec = {
            "id": nid,
            "name": f"{cc}-{seq[cc]:03d}",
            "protocol": n["protocol"],
            "country": cc,
            "latency": n.get("latency", 0),
            "kind": n["kind"],
            "ip_type": n.get("ip_type", "unknown"),
            "isp": n.get("isp", ""),
        }
        if n.get("warp_cc"):  # tested: this node can carry WARP, which then exits in warp_cc
            rec["warp_cc"], rec["warp_ms"] = n["warp_cc"], n.get("warp_ms", 0)
        rec["config"] = n["config"]
        if n.get("link"):
            rec["link"] = clean_link(n["link"]) + "#" + rec["name"]
        if n.get("ovpn"):
            rec["ovpn"] = n["ovpn"]  # original profile, for use in other OpenVPN apps
        records.append(rec)

    by_cc = defaultdict(list)
    for r in records:
        by_cc[r["country"]].append(r)
    countries = {cc: {"count": len(v), "best": min(x["latency"] for x in v),
                      "protocols": dict(Counter(x["protocol"] for x in v)),
                      "ip_types": dict(Counter(x["ip_type"] for x in v))} for cc, v in by_cc.items()}
    stats["by_country_ip_type"] = {
        cc: dict(Counter(x["ip_type"] for x in items)) for cc, items in sorted(by_cc.items())}
    stats["residential"] = sum(1 for r in records if r["ip_type"] in ("residential", "isp"))
    stats["residential_by_country"] = dict(sorted(
        Counter(r["country"] for r in records if r["ip_type"] in ("residential", "isp")).items()))
    data = {"version": 1, "updated": now.isoformat().replace("+00:00", "Z"), "count": len(records),
            "countries": dict(sorted(countries.items(), key=lambda kv: -kv[1]["count"])),
            "stats": stats, "nodes": records}
    with open(os.path.join(out_dir, "nodes.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    # compressed copy: the app downloads this one (about 6x smaller on mobile data)
    import gzip
    with gzip.open(os.path.join(out_dir, "nodes.json.gz"), "wt", encoding="utf-8", compresslevel=9) as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))

    def b64(lines):
        return base64.b64encode("\n".join(lines).encode()).decode()

    # Residential classification (residential + isp "static residential") is
    # ADDITIONAL: dc/mobile/unknown nodes stay in the main lists above/below.
    def is_residential(r):
        return r["ip_type"] in ("residential", "isp")

    all_links, residential_links = [], []
    for cc, items in by_cc.items():
        links = [x["link"] for x in items if "link" in x]
        if links:
            open(os.path.join(out_dir, "sub", f"{cc}.txt"), "w").write(b64(links))
            all_links += links
        res_links = [x["link"] for x in items if "link" in x and is_residential(x)]
        if res_links:
            open(os.path.join(out_dir, "sub", f"{cc}-residential.txt"), "w").write(b64(res_links))
            residential_links += res_links
    open(os.path.join(out_dir, "sub", "all.txt"), "w").write(b64(all_links))
    # note: OpenVPN nodes have no share link; residential OpenVPN is in the YAMLs below
    open(os.path.join(out_dir, "sub", "residential.txt"), "w").write(b64(residential_links))

    # Mihomo subscriptions: residential/isp VPN Gate OpenVPN, every country,
    # plus the JP/KR subsets. Per-country url-test groups + overall fallback.
    pool = mihomo.select(nodes)
    for fname, countries in (("vpngate-residential.yaml", None),
                             ("vpngate-jp-kr.yaml", mihomo.COUNTRIES),
                             ("vpngate-jp.yaml", ("JP",)), ("vpngate-kr.yaml", ("KR",))):
        sub = pool if countries is None else {cc: pool[cc] for cc in countries if cc in pool}
        if any(sub.values()):
            open(os.path.join(out_dir, fname), "w", encoding="utf-8").write(mihomo.render(sub))
    print("== mihomo residential by country: " +
          (", ".join(f"{cc} {len(v)}" for cc, v in pool.items()) or "none"))

    rows = "\n".join(f"| {cc} | {v['count']} | {v['best']} ms | "
                     f"{', '.join(f'{p} {c}' for p, c in v['protocols'].items())} | "
                     f"{', '.join(f'{p} {c}' for p, c in v['ip_types'].items())} |"
                     for cc, v in data["countries"].items())
    open(os.path.join(out_dir, "README.md"), "w", encoding="utf-8").write(
        f"# Nodes\n\nUpdated: {data['updated']} · Working: {len(records)} · "
        f"Residential/ISP: {stats['residential']}\n\n"
        f"| Country | Nodes | Best | Protocols | IP type |\n|---|---|---|---|---|\n{rows}\n\n"
        f"Residential by country: " +
        (", ".join(f"{cc} {n}" for cc, n in stats["residential_by_country"].items()) or "none") +
        "\n\nFiles: `sub/all.txt`, `sub/<CC>.txt`, `sub/residential.txt`, "
        "`sub/<CC>-residential.txt`, `vpngate-residential.yaml` (Mihomo, all countries), "
        "`vpngate-jp-kr.yaml`, `vpngate-jp.yaml`, `vpngate-kr.yaml`.\n")


def _dump(obj, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, separators=(",", ":"))


def _load(path: str):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def ovpn_shard_names() -> list[str]:
    """Shard names prepare writes / test reads. A single shard keeps the
    legacy name "ovpn" so the existing workflow matrix works unchanged;
    multiple shards are "ovpn0", "ovpn1", ... and need matching matrix
    entries in the workflow."""
    return ["ovpn"] if OVPN_SHARDS <= 1 else [f"ovpn{i}" for i in range(OVPN_SHARDS)]


def phase_prepare(sources: list[str], work: str, shards: int) -> None:
    """Fetch + parse + de-duplicate + reachability check, then split the work into shards."""
    os.makedirs(work, exist_ok=True)
    print("== fetch")
    proxies, ovpn, warp = fetch_all(read_sources(sources))
    stats = {"unique": len(proxies) + len(ovpn)}
    print(f"== {len(proxies)} unique proxy nodes, {len(ovpn)} OpenVPN; WARP test pool: {len(warp)} accounts")
    print("== locate servers")
    geo_hint(proxies)
    proxies = cap_per_protocol(proxies)
    print("== reachability prefilter")
    proxies = prefilter(proxies)
    print(f"   {len(proxies)} reachable")
    stats["tested"] = len(proxies) + len(ovpn)
    random.shuffle(proxies)  # spread slow / dead-heavy sources evenly across shards
    for i in range(shards):
        _dump(proxies[i::shards], os.path.join(work, f"shard-{i}.json"))
    ovpn = list({node_key(n): n for n in ovpn}.values())  # identical configs tested once
    for i, name in enumerate(ovpn_shard_names()):
        _dump(ovpn[i::len(ovpn_shard_names())], os.path.join(work, f"shard-{name}.json"))
    _dump(stats, os.path.join(work, "stats.json"))
    print(f"== {shards} proxy shards of ~{len(proxies) // max(shards, 1)} + "
          f"{len(ovpn_shard_names())} OpenVPN shard(s) sharing {len(ovpn)} servers")


def phase_test(work: str, shard: str) -> None:
    """Validate and really test one shard with sing-box."""
    nodes = _load(os.path.join(work, f"shard-{shard}.json"))
    print(f"== shard {shard}: {len(nodes)} nodes")
    nodes = singbox.validate(nodes)
    print(f"   {len(nodes)} accepted by sing-box")
    if shard.startswith("ovpn"):
        # OpenVPN handshakes are slower: smaller batches, warm-up and a retry
        alive = singbox.test(nodes, batch=100, concurrency=50, timeout=20, base_port=40000, warmup=20, retries=2)
    else:
        alive = singbox.test(nodes, concurrency=TEST_CONCURRENCY, timeout=TEST_TIMEOUT)
    print(f"   {len(alive)} working")

    # phone -> node -> WARP: which nodes can carry WARP, and which country WARP then exits in
    pool = extra.load_warp_pool()
    shard_no = SHARDS + int(shard[4:] or 0) if shard.startswith("ovpn") else int(shard)
    accounts = pool[shard_no::SHARDS + OVPN_SHARDS]  # each shard gets its own accounts
    candidates = [n for n in alive if n["protocol"] in CHAIN_PROTOCOLS]
    # spread the tests over countries (priority countries first), fastest nodes first
    by_cc: dict[str, list[dict]] = defaultdict(list)
    for n in sorted(candidates, key=lambda n: n.get("latency") or 99999):
        by_cc[n["country"]].append(n)
    order = sorted(by_cc, key=lambda cc: (cc not in PRIORITY_COUNTRIES, -len(by_cc[cc])))
    limit = CHAIN_PER_ACCOUNT * len(accounts)
    # test EVERY focus-country node (e.g. Philippines) for WARP first, no cap — WARP exits there are the goal
    picked: list[dict] = []
    for cc in FOCUS_WARP:
        picked += by_cc.pop(cc, [])
    rest_order = [cc for cc in order if cc in by_cc]
    while len(picked) < limit and any(by_cc.get(c) for c in rest_order):
        for cc in rest_order:
            if by_cc.get(cc) and len(picked) < limit:
                picked.append(by_cc[cc].pop(0))
    if accounts and picked:
        print(f"== WARP chain test: {len(picked)} nodes with {len(accounts)} WARP accounts")
        chains = singbox.test_warp_chain(picked, accounts, budget=CHAIN_BUDGET, focus=FOCUS_WARP)
        for node, cc, ms in chains:
            node["warp_cc"], node["warp_ms"] = cc, ms
        print(f"   {len(chains)} can carry WARP: " +
              ", ".join(f"{k} {v}" for k, v in Counter(cc for _, cc, _ in chains).most_common()))
    else:
        print(f"== WARP chain test skipped ({len(accounts)} accounts, {len(picked)} candidates)")
    _dump(alive, os.path.join(work, f"alive-{shard}.json"))


# --- Publish regression guard -------------------------------------------------
# Refuse to force-push a collapsed list over a healthy one. The total-count
# check alone is too weak: the OpenVPN shard carries nearly all JP/KR
# residential nodes but only ~12% of the total, so losing it (or a broken
# residential classification) would sail past a total-only guard while the
# JP/KR/residential subscriptions silently collapse. Each guarded metric
# therefore gets the same <50%-of-previous rule, but only when the previous
# base is big enough that halving is a collapse rather than normal churn
# (small bases swing wildly run to run). FORCE_PUBLISH=1 bypasses everything.
GUARD_RATIO = 0.5        # current < ratio * previous => collapsed
GUARD_MIN_BASE = 10      # per-metric minimum previous count to enforce
GUARD_TOTAL_MIN_BASE = 100  # historical total threshold, kept as-is
# (metric key, label, minimum previous base)
GUARD_METRICS = (
    ("total", "total nodes", GUARD_TOTAL_MIN_BASE),
    ("residential", "residential total", GUARD_MIN_BASE),
    ("jp_residential", "JP residential", GUARD_MIN_BASE),
    ("kr_residential", "KR residential", GUARD_MIN_BASE),
    ("jp_total", "JP total", GUARD_MIN_BASE),
    ("kr_total", "KR total", GUARD_MIN_BASE),
)


def _is_residential(node: dict) -> bool:
    return node.get("ip_type") in ("residential", "isp")


def guard_metrics_from_nodes(nodes: list[dict]) -> dict:
    """Guarded counts for the list about to be published (ip_type annotated)."""
    return {
        "total": len(nodes),
        "residential": sum(1 for n in nodes if _is_residential(n)),
        "jp_residential": sum(1 for n in nodes if n.get("country") == "JP" and _is_residential(n)),
        "kr_residential": sum(1 for n in nodes if n.get("country") == "KR" and _is_residential(n)),
        "jp_total": sum(1 for n in nodes if n.get("country") == "JP"),
        "kr_total": sum(1 for n in nodes if n.get("country") == "KR"),
    }


def guard_metrics_from_prev(data: dict) -> dict:
    """Guarded counts from the previously published nodes.json.

    Prefers the summary fields write_output emits (count, countries[CC].count,
    stats.residential / stats.residential_by_country); falls back to counting
    the node records so an older/partial file still guards what it can.
    Missing pieces read as 0, which the minimum-base rule treats as
    "not enough history to enforce" rather than a collapse.
    """
    stats = data.get("stats") or {}
    res_by_cc = stats.get("residential_by_country") or {}
    countries = data.get("countries") or {}
    nodes = data.get("nodes") or []
    from_nodes = guard_metrics_from_nodes(nodes) if nodes else {}

    def pick(value, key):
        return value if isinstance(value, (int, float)) else from_nodes.get(key, 0)

    return {
        "total": pick(data.get("count"), "total"),
        "residential": pick(stats.get("residential"), "residential"),
        "jp_residential": pick(res_by_cc.get("JP"), "jp_residential"),
        "kr_residential": pick(res_by_cc.get("KR"), "kr_residential"),
        "jp_total": pick((countries.get("JP") or {}).get("count"), "jp_total"),
        "kr_total": pick((countries.get("KR") or {}).get("count"), "kr_total"),
    }


def regression_guard_violations(current: dict, previous: dict | None,
                                force: bool = False) -> list[str]:
    """Pure guard decision: human-readable violations, empty list = publish.

    previous=None (fetch failed / no history) and force=True both publish:
    the guard must never stall updates on its own infrastructure failure.
    """
    if force or not previous:
        return []
    out = []
    for key, label, min_base in GUARD_METRICS:
        prev = previous.get(key, 0) or 0
        cur = current.get(key, 0) or 0
        # total keeps its historical strict ">" base check; the rest use ">=".
        base_ok = prev > min_base if key == "total" else prev >= min_base
        if base_ok and cur < prev * GUARD_RATIO:
            out.append(f"{label}: {cur} < {GUARD_RATIO:.0%} of previous {prev}")
    return out


def missing_ovpn_alive(found_basenames, shard_names: list[str]) -> list[str]:
    """Expected OpenVPN alive-result files that are absent entirely.

    phase_test always writes alive-<shard>.json (an empty list when nothing
    survived), so a missing file means the shard job died before uploading —
    never a normal path. A present-but-empty file is NOT flagged here; the
    count guards above judge its consequences.
    """
    found = set(found_basenames)
    return [f"alive-{name}.json" for name in shard_names
            if f"alive-{name}.json" not in found]


def phase_publish(work: str, out: str) -> None:
    """Merge shard results, classify IP types and write the published files."""
    import glob
    force = ENV("FORCE_PUBLISH") == "1"
    alive: list[dict] = []
    alive_paths = sorted(glob.glob(os.path.join(work, "**", "alive-*.json"), recursive=True))
    for path in alive_paths:
        part = _load(path)
        print(f"  {len(part):6d}  {os.path.basename(path)}")
        alive += part
    # A missing OpenVPN result file means that shard never reported; its
    # JP/KR residential nodes would silently vanish from the subscriptions.
    missing = missing_ovpn_alive([os.path.basename(p) for p in alive_paths],
                                 ovpn_shard_names())
    if missing and not force:
        sys.exit(f"regression guard: missing OpenVPN result file(s) {', '.join(missing)} "
                 f"(shard job failed?); keeping previous list. "
                 f"Set FORCE_PUBLISH=1 to publish anyway")
    stats_files = glob.glob(os.path.join(work, "**", "stats.json"), recursive=True)
    stats = _load(stats_files[0]) if stats_files else {}
    final = finalize(alive)
    annotate_ip_types(final)
    stats["working"] = len(final)
    stats["by_ip_type"] = dict(Counter(n.get("ip_type", "unknown") for n in final))
    stats["by_protocol"] = dict(Counter(n["protocol"] for n in final))
    stats["warp_chain"] = dict(Counter(n["warp_cc"] for n in final if n.get("warp_cc")))
    if not final:
        sys.exit("no working nodes; keeping the previous list")
    # Regression guard: refuse to publish a collapsed list over a healthy one.
    if not force:
        previous = None
        try:
            import urllib.request
            req = urllib.request.Request(
                "https://raw.githubusercontent.com/focsob/Fatbo-vpn-hub/nodes/nodes.json",
                headers={"User-Agent": "vpn-hub-guard"})
            previous = guard_metrics_from_prev(
                json.loads(urllib.request.urlopen(req, timeout=20).read()))
        except Exception as e:
            # Fail open on purpose: a fetch hiccup must not stall hourly
            # updates — but say so loudly, the guard is blind this run.
            print(f"  WARNING: regression guard skipped, previous list "
                  f"unavailable ({e}); publishing unguarded")
        violations = regression_guard_violations(
            guard_metrics_from_nodes(final), previous, force=force)
        if violations:
            sys.exit("regression guard: " + "; ".join(violations) +
                     "; keeping previous list. Set FORCE_PUBLISH=1 to publish anyway")
    write_output(final, out, stats)
    print(f"== wrote {len(final)} nodes in {len({n['country'] for n in final})} countries -> {out}")


def main() -> None:
    ap = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("phase", nargs="?", default="all", choices=["all", "prepare", "test", "publish"])
    ap.add_argument("--sources", nargs="*", default=[os.path.join(here, "sources.txt"),
                                                      os.path.join(here, "custom_sources.txt")])
    ap.add_argument("--work", default="work")
    ap.add_argument("--shard", default="0")
    ap.add_argument("--shards", type=int, default=SHARDS)
    ap.add_argument("--out", default="out")
    args = ap.parse_args()
    random.seed()

    if args.phase in ("all", "prepare"):
        phase_prepare(args.sources, args.work, 1 if args.phase == "all" else args.shards)
    if args.phase == "all":
        phase_test(args.work, "0")
        for name in ovpn_shard_names():
            phase_test(args.work, name)
    elif args.phase == "test":
        phase_test(args.work, args.shard)
    if args.phase in ("all", "publish"):
        phase_publish(args.work, args.out)


if __name__ == "__main__":
    socket.setdefaulttimeout(30)
    main()
