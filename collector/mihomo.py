"""Mihomo subscriptions for residential VPN Gate OpenVPN nodes, every country.

Adapted from erick-hj010/vpngate-auto-sub (build_clash.py): same proxy
fields, DNS-through-group and url-test/fallback group layout.  Unlike the
upstream generator this only emits nodes the collector already tested
alive and classified residential/isp, and drops the Tsukuba public-vpn
relay segment (219.100.37.0/24), which is heavily risk-flagged.
"""

from __future__ import annotations

import ipaddress
import re

import yaml

COUNTRIES = ("JP", "KR")
# per-country cap inside the YAML only (url-test load on the client);
# the main node lists stay uncapped. Alive residential counts are far below this.
MAX_PER_COUNTRY = 32
_PUBLIC_RELAY = ipaddress.ip_network("219.100.37.0/24")
_TOKEN = re.compile(r"^[A-Za-z0-9._:-]+$")


def _block(cfg: str, tag: str) -> str | None:
    m = re.search(r"<%s>\s*(.*?)\s*</%s>" % (tag, tag), cfg, re.S)
    return m.group(1).strip() if m else None


def _proxy(name: str, ovpn: str) -> dict | None:
    remote = re.search(r"^remote\s+(\S+)\s+(\d+)(?:\s+(\w+))?", ovpn, re.M)
    if not remote or "public-vpn" in ovpn:
        return None
    server, port = remote.group(1), int(remote.group(2))
    try:
        if ipaddress.ip_address(server) in _PUBLIC_RELAY:
            return None
    except ValueError:
        pass
    proto_m = re.search(r"^proto\s+(\w+)", ovpn, re.M)
    proto = (remote.group(3) or (proto_m.group(1) if proto_m else "udp")).lower()
    proto = "tcp" if proto.startswith("tcp") else "udp"
    cipher_m = re.search(r"^cipher\s+(\S+)", ovpn, re.M)
    auth_m = re.search(r"^auth\s+(\S+)", ovpn, re.M)
    cipher = cipher_m.group(1) if cipher_m else "AES-128-CBC"
    auth = auth_m.group(1).upper() if auth_m else "SHA1"
    ca = _block(ovpn, "ca")
    if not ca or not all(_TOKEN.match(x) for x in (server, cipher, auth)):
        return None
    proxy = {
        "name": name, "type": "openvpn", "server": server, "port": port,
        "proto": proto, "udp": proto == "udp",
        "username": "vpn", "password": "vpn",
        # only the node's own cipher first: GCM-first blackholes CBC nodes
        "cipher": cipher, "data-ciphers": [cipher],
        "data-ciphers-fallback": cipher, "auth": auth, "comp-lzo": "no",
        "ca": ca + "\n",
    }
    for tag in ("cert", "key"):
        if _block(ovpn, tag):
            proxy[tag] = _block(ovpn, tag) + "\n"
    return proxy


def _country_order(countries) -> list[str]:
    """JP/KR first (the original ask), then every other country alphabetically."""
    rest = sorted(c for c in countries if c not in COUNTRIES)
    return [c for c in COUNTRIES if c in countries] + rest


def select(nodes: list[dict], countries: tuple[str, ...] | None = None) -> dict[str, list[dict]]:
    """Alive residential/isp OpenVPN nodes -> Mihomo proxies by country.

    countries=None means every country present; pass a tuple to restrict
    (e.g. the JP/KR files). dc/mobile/unknown stay in the main lists only.
    """
    out: dict[str, list[dict]] = {}
    seen: set[tuple[str, int]] = set()
    for n in sorted(nodes, key=lambda x: x.get("latency") or 99999):
        cc = n.get("country")
        if not cc or (countries is not None and cc not in countries):
            continue
        if n.get("protocol") != "openvpn" or not n.get("ovpn"):
            continue
        if n.get("ip_type") not in ("residential", "isp"):
            continue
        bucket = out.setdefault(cc, [])
        if len(bucket) >= MAX_PER_COUNTRY:
            continue
        proxy = _proxy(f"{cc}-{len(bucket) + 1:02d}-residential", n["ovpn"])
        if not proxy or (proxy["server"], proxy["port"]) in seen:
            continue
        seen.add((proxy["server"], proxy["port"]))
        bucket.append(proxy)
    return {cc: out[cc] for cc in _country_order(out) if out[cc]}


def render(by_country: dict[str, list[dict]]) -> str:
    order = _country_order(by_country)
    proxies = [p for cc in order for p in by_country.get(cc, [])]
    groups = []
    for cc in order:
        names = [p["name"] for p in by_country.get(cc, [])]
        if names:
            groups.append({
                "name": f"自动切换-{cc}", "type": "url-test",
                "url": "https://1.1.1.1/cdn-cgi/trace", "expected-status": 200,
                "interval": 180, "tolerance": 80, "lazy": False, "proxies": names,
            })
    auto = [g["name"] for g in groups]
    if len(auto) > 1:
        groups.append({"name": "自动切换", "type": "fallback",
                       "url": "https://1.1.1.1/cdn-cgi/trace", "expected-status": 200,
                       "interval": 180, "lazy": False, "proxies": auto})
        auto = ["自动切换"] + auto
    groups.append({"name": "节点选择", "type": "select",
                   "proxies": auto + [p["name"] for p in proxies]})
    doc = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule",
        "log-level": "info", "ipv6": False,
        "dns": {
            "enable": True, "listen": "127.0.0.1:1053", "ipv6": False,
            "enhanced-mode": "redir-host",
            "nameserver": ["https://8.8.8.8/dns-query#节点选择",
                           "https://1.1.1.1/dns-query#节点选择"],
            "proxy-server-nameserver": ["223.5.5.5", "8.8.8.8"],
            "default-nameserver": ["223.5.5.5"],
        },
        "proxies": proxies, "proxy-groups": groups,
        "rules": ["MATCH,节点选择"],
    }
    return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=4096)
