"""OpenVPN (VPN Gate / .ovpn URLs) and WireGuard (Cloudflare WARP) sources."""

from __future__ import annotations

import base64
import csv
import datetime
import io
import ipaddress
import json
import os
import re
import select
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

UA = "Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Mobile Safari/537.36"


def http_get(url: str, timeout: int = 30, limit: int = 40 << 20) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(limit).decode("utf-8", "ignore")


_IP_RE = r"(?:\d{1,3}\.){3}\d{1,3}"


def scrape_proxies(url: str, scheme: str, timeout: int = 30, cap: int = 10000) -> list[str]:
    """Best-effort: pull ip:port pairs out of a human proxy-list web page and turn them into
    scheme://ip:port links. Many such sites obfuscate with JavaScript or block datacentre IPs,
    so this often returns little; the collector tests whatever it does find like any other node."""
    html = http_get(url, timeout=timeout)
    pairs: list[tuple[str, str]] = []
    # 1) ip:port written together (e.g. 1.2.3.4:8080)
    for m in re.finditer(rf"\b({_IP_RE})\s*[:|]\s*(\d{{2,5}})\b", html):
        pairs.append((m.group(1), m.group(2)))
    # 2) ip and port in adjacent cells / close markup (bounded lookahead to limit false pairings)
    if len(pairs) < 20:
        for m in re.finditer(rf"\b({_IP_RE})\b.{{1,80}}?\b(\d{{2,5}})\b", html, re.S):
            pairs.append((m.group(1), m.group(2)))
    links, seen = [], set()
    for ip, port in pairs:
        try:
            p = int(port)
        except ValueError:
            continue
        if not (1 <= p <= 65535):
            continue
        octs = ip.split(".")
        if any(int(o) > 255 for o in octs):
            continue
        key = f"{ip}:{p}"
        if key in seen:
            continue
        seen.add(key)
        links.append(f"{scheme}://{key}")
        if len(links) >= cap:
            break
    return links


# --------------------------------------------------------------------------- OpenVPN

# Directives that can run scripts / read local files / take over the client.
# Profiles come from third-party mirrors and are republished verbatim in
# nodes.json for use in other OpenVPN apps, so strip these before publishing.
_DANGEROUS_OVPN = {
    "up", "down", "route-up", "route-pre-down", "down-pre", "ipchange",
    "learn-address", "client-connect", "client-disconnect", "plugin",
    "script-security", "management", "tls-verify", "auth-user-pass-verify",
    "config", "setenv", "log", "log-append", "status", "writepid",
    "daemon", "chroot", "cd", "tmp-dir", "crl-verify",
}


def _tidy_ovpn(text: str) -> str:
    kept, in_block = [], False
    for ln in text.replace("\r", "").splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("</"):
            in_block = False
        elif s.startswith("<") and s.endswith(">"):
            in_block = True
        elif not in_block:
            parts = s.split()
            key = parts[0].lower()
            if key in _DANGEROUS_OVPN:
                continue
            # auth-user-pass <file> reads credentials from a local path;
            # the bare form (prompt) is left so ovpn_to_singbox rejects it.
            if key == "auth-user-pass" and len(parts) > 1:
                continue
        kept.append(ln.rstrip())
    lines = kept
    body = "\n".join(lines)
    m = re.search(r"^cipher\s+(\S+)", body, re.M)
    if m and "data-ciphers" not in body:
        # OpenVPN 2.6 (OpenVPN for Android) refuses old CBC-only servers without this
        body += f"\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:{m.group(1)}"
        body += f"\ndata-ciphers-fallback {m.group(1)}"
    return body + "\n"


def _remote(ovpn: str) -> tuple[str, int, str] | None:
    m = re.search(r"^remote\s+(\S+)\s+(\d+)(?:\s+(\w+))?", ovpn, re.M)
    if not m:
        return None
    proto = (m.group(3) or "").lower()
    if not proto:
        p = re.search(r"^proto\s+(\w+)", ovpn, re.M)
        proto = p.group(1).lower() if p else "udp"
    return m.group(1), int(m.group(2)), "tcp" if proto.startswith("tcp") else "udp"


_BLOCK = re.compile(r"(?s)<([a-z0-9-]+)>\s*(.*?)\s*</\1>")


def ovpn_to_singbox(text: str) -> dict | None:
    """Translate a client .ovpn profile into a sing-box (1.14+) openvpn-client endpoint."""
    blocks = {k.lower(): v.strip() for k, v in _BLOCK.findall(text)}
    body = _BLOCK.sub("", text)
    opts: dict[str, list[str]] = {}
    remotes: list[list[str]] = []
    for line in body.splitlines():
        parts = line.strip().split()
        if not parts or parts[0].startswith(("#", ";")):
            continue
        key = parts[0].lower()
        if key == "remote":
            remotes.append(parts[1:])
        else:
            opts[key] = parts[1:]
    if not remotes or "ca" not in blocks:
        return None
    if "secret" in opts or "auth-user-pass" in opts or "pkcs12" in opts:
        return None  # static-key mode, password login or PKCS#12 bundles are not handled
    proto = (opts.get("proto") or ["udp"])[0].lower()
    network = "tcp" if proto.startswith("tcp") else "udp"
    default_port = int((opts.get("port") or ["1194"])[0])
    servers = []
    for r in remotes:
        try:
            port = int(r[1]) if len(r) > 1 else default_port
        except ValueError:
            continue
        net = network if len(r) < 3 else ("tcp" if r[2].lower().startswith("tcp") else "udp")
        servers.append({"server": r[0], "server_port": port, "network": net})
    if not servers:
        return None

    tls: dict = {"certificate": blocks["ca"], "certificate_profile": "insecure", "version_min": "1.0"}
    if "cert" in blocks and "key" in blocks:
        tls["client_certificate"] = blocks["cert"]
        tls["client_key"] = blocks["key"]
    rct = (opts.get("remote-cert-tls") or [""])[0].lower()
    tls["remote_certificate_tls"] = rct if rct in ("server", "client") else "none"
    if "verify-x509-name" in opts and opts["verify-x509-name"]:
        args = opts["verify-x509-name"]
        tls["server_name"] = args[0].strip("'\"")
        kind = args[1].lower() if len(args) > 1 else "subject"
        tls["server_name_type"] = {"name": "name", "name-prefix": "name-prefix"}.get(kind, "subject")
    for block, wrap in (("tls-crypt-v2", "tls_crypt_v2"), ("tls-crypt", "tls_crypt"), ("tls-auth", "tls_auth")):
        if block in blocks:
            cw = {"type": wrap, "key": blocks[block]}
            if wrap == "tls_auth":
                kd = (opts.get("key-direction") or [""])[0]
                if kd in ("0", "1"):
                    cw["direction"] = "client" if kd == "1" else "server"
            tls["control_wrap"] = cw
            break

    cfg: dict = {"type": "openvpn-client", "network": network, "tls": tls, "mtu": 1400}
    if len(servers) == 1:
        cfg["server"], cfg["server_port"], cfg["network"] = servers[0]["server"], servers[0]["server_port"], \
            servers[0]["network"]
    else:
        cfg["servers"] = servers
    cipher = (opts.get("cipher") or [""])[0]
    if "data-ciphers" in opts and opts["data-ciphers"]:
        ciphers = opts["data-ciphers"][0].split(":")
    else:
        ciphers = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"]
    if cipher and cipher not in ciphers:
        ciphers.append(cipher)
    cfg["data_ciphers"] = ciphers
    if cipher:
        cfg["data_ciphers_fallback"] = cipher
    if opts.get("auth"):
        cfg["auth"] = opts["auth"][0]
    if "comp-lzo" in opts or "compress" in opts:
        cfg["allow_compression"] = "asym"
    return cfg


def _ovpn_node(text: str, country_hint: str | None, exit_ip: str = "", score: int = 0) -> dict | None:
    """Wrap an .ovpn profile as a node that sing-box can test and the app can use directly."""
    tidy = _tidy_ovpn(text)
    cfg = ovpn_to_singbox(tidy)
    if not cfg:
        return None
    return {"protocol": "openvpn", "kind": "endpoint", "config": cfg, "ovpn": tidy, "link": "",
            "country_hint": country_hint, "exit_ip_hint": exit_ip, "score": score}


_CC_RE = re.compile(r"^[A-Z]{2}$")


def _cc(value: object) -> str:
    cc = str(value or "").strip().upper()
    return cc if _CC_RE.match(cc) else "ZZ"


def _vpngate_get(url: str, timeout: int = 30) -> str:
    """Fetch a vpngate.net URL over HTTPS, falling back to HTTP.

    The official site supports HTTPS (GitHub Actions runners use it), but
    some networks get an empty reply on HTTPS while HTTP works, so try
    HTTPS first and only downgrade for vpngate.net itself. Other hosts
    (GitHub mirrors) are fetched exactly as given.
    """
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host != "vpngate.net" and not host.endswith(".vpngate.net"):
        return http_get(url, timeout=timeout)
    https_url = re.sub(r"^http://", "https://", url)
    http_url = re.sub(r"^https://", "http://", url)
    last_err: Exception | None = None
    for candidate in dict.fromkeys((https_url, http_url)):
        try:
            text = http_get(candidate, timeout=timeout)
            if text.strip():
                return text
            last_err = ValueError(f"empty reply from {candidate}")
        except Exception as e:  # noqa: BLE001
            last_err = e
    raise last_err or ValueError(f"could not fetch {url}")


def _vpngate_csv(text: str, limit: int = 0) -> list[dict]:
    """Parse one VPN Gate API CSV snapshot (official, mirror or GitHub copy)."""
    rows = [ln for ln in text.splitlines() if ln and not ln.startswith("*")]
    if rows and rows[0].startswith("#"):
        rows[0] = rows[0][1:]
    out = []
    for row in csv.DictReader(io.StringIO("\n".join(rows))):
        try:
            ovpn = base64.b64decode(row.get("OpenVPN_ConfigData_Base64") or "").decode("utf-8", "ignore")
            score = int(float(row.get("Score") or 0))
        except (ValueError, TypeError):
            continue
        if "remote " not in ovpn:
            continue
        node = _ovpn_node(ovpn, _cc(row.get("CountryShort")), (row.get("IP") or "").strip(), score)
        if node:
            out.append(node)
    out.sort(key=lambda n: -n["score"])  # best first, so a cap (if ever set) keeps the best
    return out[:limit] if limit > 0 else out


def vpngate(url: str, limit: int = 0) -> list[dict]:
    """Every VPN Gate server the API lists, all countries (limit<=0 = no cap)."""
    return _vpngate_csv(_vpngate_get(url), limit)


_MIRROR_RE = re.compile(r"https?://([A-Za-z0-9.-]+):(\d{2,5})/en/")


def vpngate_mirrors(sites_url: str, max_mirrors: int = 8, limit: int = 0) -> list[dict]:
    """VPN Gate official mirror sites: each mirror's API returns a different
    ~98-server rolling window, so merging them multiplies coverage.
    Mirror IP:port pairs rotate daily, so discover them from sites.aspx
    every run instead of hard-coding."""
    html = _vpngate_get(sites_url)
    mirrors: list[str] = []
    for host, port_s in _MIRROR_RE.findall(html):
        port = int(port_s)
        if not (1 <= port <= 65535) or host.lower() in ("localhost",) or host.lower().endswith(".local"):
            continue
        try:
            if not ipaddress.ip_address(host).is_global:
                continue  # never fetch private/loopback/link-local targets from a web page
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?", host):
                continue
        base = f"http://{host}:{port}"
        if base not in mirrors:
            mirrors.append(base)
        if len(mirrors) >= max_mirrors:
            break
    print(f"  vpngate mirrors discovered: {len(mirrors)}")

    def get(base: str) -> list[dict]:
        try:
            got = _vpngate_csv(http_get(f"{base}/api/iphone/", timeout=25), limit)
            print(f"  {len(got):6d}  {base}/api/iphone/ (OpenVPN mirror)")
            return got
        except Exception as e:  # noqa: BLE001
            print(f"  ! mirror {base}: {e}")
            return []

    out: list[dict] = []
    if mirrors:
        with ThreadPoolExecutor(min(8, len(mirrors))) as pool:
            for got in pool.map(get, mirrors):
                out += got
    return out


_POOL_CONFIG_RE = re.compile(r"^pool/configs/[A-Za-z0-9._-]+\.json$")


def vpngate_pool(url: str, limit: int = 200, max_age_h: float = 6) -> list[dict]:
    """Rolling 7-day VPN Gate pool (GeorgeXie2333 mirror): keep only servers
    seen within max_age_h, best probe quality first (vpn verified > tcp
    reachable > not failed), rare countries before the JP/KR/RU/TH bulk,
    higher score first, capped at limit."""
    data = json.loads(http_get(url, timeout=60))
    servers = data.get("servers") if isinstance(data, dict) else None
    if not isinstance(servers, list):
        return []
    now = datetime.datetime.now(datetime.timezone.utc)

    def age_h(entry: dict) -> float:
        try:
            seen = datetime.datetime.fromisoformat(str(entry.get("last_seen_at")).replace("Z", "+00:00"))
            return (now - seen).total_seconds() / 3600
        except ValueError:
            return 1e9

    def quality(entry: dict) -> int:
        vpn = (entry.get("vpn_probe") or {}).get("status")
        tcp = (entry.get("tcp_probe") or {}).get("status")
        if vpn == "verified":
            return 0
        if tcp == "reachable":
            return 1
        return 3 if vpn == "failed" or tcp == "unreachable" else 2

    def score(entry: dict) -> int:
        try:
            return int(float(entry.get("score") or 0))
        except (TypeError, ValueError):
            return 0

    fresh = [e for e in servers if isinstance(e, dict) and age_h(e) <= max_age_h
             and _POOL_CONFIG_RE.match(str((e.get("config") or {}).get("path") or ""))]
    # Round-robin within each quality tier, rarest country first, so the cap
    # keeps country diversity instead of filling up with JP/KR.
    selected: list[dict] = []
    for tier in range(4):
        if limit > 0 and len(selected) >= limit:
            break
        by_cc: dict[str, list[dict]] = {}
        for entry in sorted((e for e in fresh if quality(e) == tier), key=lambda e: -score(e)):
            by_cc.setdefault(_cc(entry.get("country_code")), []).append(entry)
        order = sorted(by_cc, key=lambda cc: len(by_cc[cc]))
        depth = 0
        while order and (limit <= 0 or len(selected) < limit):
            progressed = False
            for cc in order:
                if depth < len(by_cc[cc]) and (limit <= 0 or len(selected) < limit):
                    selected.append(by_cc[cc][depth])
                    progressed = True
            depth += 1
            if not progressed:
                break
    base = url.rsplit("/pool/", 1)[0]

    def get(entry: dict) -> dict | None:
        path = str((entry.get("config") or {}).get("path") or "")
        if not _POOL_CONFIG_RE.match(path):
            return None
        try:
            cfg = json.loads(http_get(f"{base}/{path}", timeout=25))
            ovpn = base64.b64decode(cfg.get("openvpn_config_base64") or "").decode("utf-8", "ignore")
        except Exception as e:  # noqa: BLE001
            print(f"  ! pool config {path}: {e}")
            return None
        if "remote " not in ovpn:
            return None
        return _ovpn_node(ovpn, _cc(entry.get("country_code")),
                          str(entry.get("ip") or "").strip(), score(entry))

    out: list[dict] = []
    if selected:
        with ThreadPoolExecutor(16) as pool:
            out = [n for n in pool.map(get, selected) if n]
    print(f"  pool: {len(fresh)} fresh (<= {max_age_h}h), selected {len(selected)}, "
          f"usable {len(out)} in {len({n['country_hint'] for n in out})} countries")
    return out


def dedupe_ovpn(nodes: list[dict]) -> list[dict]:
    """One node per remote host:port/proto (same server from several sources
    would otherwise be tested repeatedly); keep the highest score."""
    best: dict[tuple[str, int, str], dict] = {}
    rest: list[dict] = []
    for node in nodes:
        remote = _remote(node.get("ovpn") or "")
        if not remote:
            rest.append(node)
            continue
        key = (remote[0].lower(), remote[1], remote[2])
        if key not in best or (node.get("score") or 0) > (best[key].get("score") or 0):
            best[key] = node
    return list(best.values()) + rest


def ovpn_url(url: str) -> list[dict]:
    text = http_get(url)
    if "remote " not in text:
        return []
    node = _ovpn_node(text, None)
    return [node] if node else []


def test_openvpn(nodes: list[dict], concurrency: int = 12, timeout: int = 25) -> list[dict]:
    """Bring each tunnel up (without touching routes) and keep the ones that finish the handshake.

    Needs root (CI runs the collector with sudo). Without the openvpn binary the step is skipped.
    """
    if not nodes:
        return []
    if subprocess.run(["which", "openvpn"], capture_output=True).returncode != 0 or os.geteuid() != 0:
        print("  ! openvpn missing or not root; OpenVPN nodes kept untested")
        return []

    def one(args):
        i, node = args
        with tempfile.NamedTemporaryFile("w", suffix=".ovpn", delete=False) as f:
            f.write(node["ovpn"])
            path = f.name
        t0 = time.time()
        proc = subprocess.Popen(
            ["openvpn", "--config", path, "--dev", f"tunvt{i}", "--dev-type", "tun", "--route-nopull",
             "--pull-filter", "ignore", "redirect-gateway", "--pull-filter", "ignore", "dhcp-option",
             "--script-security", "0", "--connect-retry-max", "1", "--connect-timeout", "10",
             "--resolv-retry", "0", "--auth-nocache", "--verb", "3"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        ok = False
        try:
            end = t0 + timeout
            fd = proc.stdout.fileno()
            buf = b""
            while time.time() < end:
                ready, _, _ = select.select([fd], [], [], 0.5)
                if ready:
                    chunk = os.read(fd, 65536)
                    if not chunk:  # process exited
                        break
                    buf += chunk
                    if b"Initialization Sequence Completed" in buf:
                        ok = True
                        break
                    if b"AUTH_FAILED" in buf:
                        break
                elif proc.poll() is not None:
                    break
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
            os.unlink(path)
        if not ok:
            return None
        return {**node, "latency": int((time.time() - t0) * 1000)}

    def safe(args):
        try:
            return one(args)
        except Exception as e:  # noqa: BLE001
            print(f"  ! OpenVPN test error: {e}")
            return None

    with ThreadPoolExecutor(concurrency) as pool:
        results = list(pool.map(safe, enumerate(nodes)))
    alive = []
    for r in results:
        if r:
            r["country"] = r.pop("country_hint", None) or "ZZ"
            r.pop("score", None)
            alive.append(r)
    return alive


# --------------------------------------------------------------------------- WireGuard (Cloudflare WARP)

WARP_PEER_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
WARP_ENDPOINTS = ["162.159.192.1", "162.159.193.1", "162.159.195.1", "188.114.97.1"]


WARP_CACHE = os.environ.get("WARP_CACHE", "warp_cache.json")


WARP_NEW_PER_RUN = int(os.environ.get("WARP_NEW_PER_RUN", "6"))


def warp_accounts(count: int) -> list[dict]:
    """Private pool of WARP accounts used only to test node -> WARP chains (never published).

    The pool lives in the GitHub Actions cache and grows by a few accounts per run up to `count`,
    so Cloudflare's registration API is not hammered.
    """
    pool: list[dict] = []
    try:
        cached = json.load(open(WARP_CACHE))
        if isinstance(cached, list):
            pool = cached
    except (OSError, ValueError):
        pass
    missing = min(max(count - len(pool), 0), WARP_NEW_PER_RUN)
    if missing:
        pool += _register_warp(missing)
        try:
            os.makedirs(os.path.dirname(os.path.abspath(WARP_CACHE)), exist_ok=True)
            json.dump(pool, open(WARP_CACHE, "w"))
        except OSError:
            pass
    return pool[:count]


def load_warp_pool() -> list[dict]:
    try:
        pool = json.load(open(WARP_CACHE))
        return pool if isinstance(pool, list) else []
    except (OSError, ValueError):
        return []


def _register_warp(count: int) -> list[dict]:
    """Register anonymous Cloudflare WARP devices and emit WireGuard endpoints for them."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except ImportError:
        print("  ! python package 'cryptography' missing; WARP skipped")
        return []
    nodes = []
    for i in range(count):
        priv = X25519PrivateKey.generate()
        priv_b64 = base64.b64encode(priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                       serialization.NoEncryption())).decode()
        pub_b64 = base64.b64encode(priv.public_key().public_bytes(serialization.Encoding.Raw,
                                                                  serialization.PublicFormat.Raw)).decode()
        body = json.dumps({
            "install_id": "", "fcm_token": "", "key": pub_b64, "type": "Android", "model": "PC",
            "locale": "en_US", "warp_enabled": True,
            "tos": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        }).encode()
        req = urllib.request.Request("https://api.cloudflareclient.com/v0a2158/reg", data=body, method="POST",
                                     headers={"User-Agent": "okhttp/3.12.1", "CF-Client-Version": "a-6.10-2158",
                                              "Content-Type": "application/json; charset=UTF-8"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read())
            conf = data.get("config") or data.get("result", {}).get("config")
            v4 = conf["interface"]["addresses"]["v4"]
            v6 = conf["interface"]["addresses"].get("v6")
            peer_key = conf["peers"][0].get("public_key") or WARP_PEER_KEY
            reserved = list(base64.b64decode(conf.get("client_id", "AAAA")))[:3]
        except Exception as e:  # noqa: BLE001
            print(f"  ! WARP registration failed: {e}")
            continue
        endpoint = WARP_ENDPOINTS[i % len(WARP_ENDPOINTS)]
        addresses = [f"{v4}/32"] + ([f"{v6}/128"] if v6 else [])
        cfg = {"type": "wireguard", "address": addresses, "private_key": priv_b64, "mtu": 1280,
               "peers": [{"address": endpoint, "port": 2408, "public_key": peer_key,
                          "allowed_ips": ["0.0.0.0/0", "::/0"], "reserved": reserved + [0] * (3 - len(reserved))}]}
        link = (f"wireguard://{urllib.parse.quote(priv_b64, safe='')}@{endpoint}:2408"
                f"?publickey={urllib.parse.quote(peer_key, safe='')}"
                f"&address={urllib.parse.quote(','.join(addresses), safe='')}"
                f"&reserved={','.join(map(str, cfg['peers'][0]['reserved']))}&mtu=1280")
        nodes.append({"protocol": "wireguard", "kind": "endpoint", "config": cfg, "link": link, "warp": True})
        time.sleep(1)
    return nodes

