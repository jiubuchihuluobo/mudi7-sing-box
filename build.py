"""Offline build for GL-E5800. Only pack may emit an installable bundle."""
import argparse
import hashlib
import io
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tarfile
import tempfile

from config import configuration, require

ROOT = Path(__file__).resolve().parent
RESOLVERS = ("223.5.5.5 223.6.6.6 2400:3200::1 2400:3200:baba::1 "
             "119.29.29.29 119.28.28.28 2402:4e00:: 2402:4e00:1:: "
             "1.1.1.1 1.0.0.1 2606:4700:4700::1111 2606:4700:4700::1001 "
             "8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844 "
             "9.9.9.9 149.112.112.112 2620:fe::fe 2620:fe::9").split()
ASSETS = ROOT / "assets"
ROUTER = ROOT / "router"
DIST = ROOT / "dist"
LOCAL = ("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 "
         "172.16.0.0/12 192.168.0.0/16 192.0.0.0/24 192.0.2.0/24 198.18.0.0/15 "
         "198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 "
         "::/128 ::1/128 fc00::/7 fe80::/10 ff00::/8 2001:db8::/32").split()


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def asset_paths():
    check = ASSETS / "check.exe" if sys.platform == "win32" else ROOT / ".work/check-linux"
    return check, ASSETS / "sing-box", ASSETS / "geoip-cn.srs", ASSETS / "geosite-cn.srs"


def verify():
    lock = json.loads((ASSETS / "lock.json").read_text())
    paths = asset_paths()
    for path in paths:
        require(path.is_file(), f"缺少 {path.name}，请先运行 python -B fetch_assets.py")
        require(digest(path) == lock[path.name]["sha256"], f"资产校验失败 {path.name}")
    return paths[0]


def networks(items):
    require(isinstance(items, list) and all(isinstance(i, str) for i in items), "CIDR 列表无效")
    result = [ip.ip_network(v, strict=True) for v in items]
    require(all(n.prefixlen and "%" not in str(n) for n in result), "禁止默认路由或带 scope 的地址")
    return result


def macs(items, demo):
    require(isinstance(items, list), "终端必须为 MAC 数组")
    out = set()
    for mac in items:
        require(re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", mac)
                and not int(mac[:2], 16) & 1 and mac != "00:00:00:00:00:00", "LAN MAC 无效")
        require(demo or mac != "02:00:00:00:00:07", "请替换示例 MAC")
        out.add(mac.lower())
    return sorted(out)


def render(settings, cn, all_lan=False, demo=False):
    require(set(settings) - {"lan_api"} == {"nodes", "default", "clients", "bypass_clients", "force_direct", "force_proxy"},
            "配置字段必须与示例一致")
    clients = macs(settings["clients"], demo)
    bypass = macs(settings["bypass_clients"], demo)
    require(bool(clients) != all_lan, "试点需要 clients，整网需清空 clients 并显式传入 --all-lan")
    require(not set(clients).intersection(bypass), "受管与旁路 MAC 重叠")
    scope = ['iifname != "br-lan" return', 'ether saddr @bypass_clients return']
    if not all_lan:
        scope.append("ether saddr != @proxy_clients return")
    sets = []
    counts = {}

    def add(name, kind, values):
        opts = "" if kind == "ether_addr" else " flags interval; auto-merge;"
        body = " elements = { " + ", ".join(values) + " };" if values else ""
        sets.append(f"    set {name} {{ type {kind};{opts}{body} }}")
        counts[name] = len(values)

    add("bypass_clients", "ether_addr", bypass)
    add("proxy_clients", "ether_addr", clients)
    membership = "\n".join(sets)
    groups = dict(local=networks(LOCAL), cn=networks(cn), resolver=networks(RESOLVERS),
                  force_proxy=networks(settings["force_proxy"]),
                  force_direct=networks(settings["force_direct"]))
    for a in groups["force_proxy"]:
        require(not any(a.overlaps(b) for b in groups["force_direct"] + groups["local"]
                        if a.version == b.version), "强制代理与保留/强制直连范围重叠")
    for label, nets in groups.items():
        for v in (4, 6):
            entries = ip.collapse_addresses(n for n in nets if n.version == v)
            add(f"{label}{v}", f"ipv{v}_addr", list(map(str, entries)))
    require(counts["cn4"] and counts["cn6"], "GeoIP 缺失 IPv4 或 IPv6")
    policy = (ROUTER / "policy.nft.in").read_text(encoding="utf8")
    policy = policy.replace("@CLIENTS@", membership).replace("@SETS@", "\n".join(sets))
    return policy.replace("@SCOPE@", "\n".join("        "+l for l in scope)), counts


def payload(directory, settings, demo, all_lan):
    check = verify()
    cfg = configuration(settings, secrets.token_urlsafe(32), demo)
    tmp = directory / "geo.json"
    subprocess.run([check, "rule-set", "decompile", "-o", tmp, ASSETS / "geoip-cn.srs"], check=True)
    rules = json.loads(tmp.read_bytes())["rules"]
    require(len(rules) == 1 and set(rules[0]) == {"ip_cidr"}, "未识别的 GeoIP 规则结构")
    policy, counts = render(settings, rules[0]["ip_cidr"], all_lan, demo)
    tmp.unlink()
    files = {
        "policy.nft": policy.encode(),
        "config.json": (json.dumps(cfg, indent=2) + "\n").encode(),
        "mode": (("demo" if demo else "all" if all_lan else "pilot") + "\n").encode(),
        "geosite-cn.srs": (ASSETS / "geosite-cn.srs").read_bytes(),
    }
    for name in ("input.nft", "control", "service", "install.sh"):
        files[name] = (ROUTER / name).read_text(encoding="utf8").encode()
    subprocess.run([check, "check", "-D", ASSETS, "-c", "stdin"], input=files["config.json"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not demo:
        for name in ("sing-box", "LICENSE"):
            files[name] = (ASSETS / name).read_bytes()
    files["SHA256SUMS"] = "".join(f"{hashlib.sha256(files[n]).hexdigest()}  {n}\n"
                                 for n in sorted(files)).encode()
    return files, counts


def archive(files, sink):
    with tarfile.open(fileobj=sink, mode="w:gz", compresslevel=4) as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo("mudi-sb/" + name)
            info.mode = 0o700 if name in {"control", "install.sh", "service", "sing-box"} else 0o600
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["demo", "pack"])
    ap.add_argument("--settings", type=Path)
    ap.add_argument("--all-lan", action="store_true")
    args = ap.parse_args()
    demo = args.action == "demo"
    require((demo and not args.settings and not args.all_lan) or (not demo and args.settings),
            "demo 仅使用示例，pack 需要 --settings private.json")
    settings = json.loads(((ROOT / "settings.example.json") if demo else args.settings).read_bytes())
    DIST.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=DIST) as temp:
        directory = Path(temp) / "mudi-sb"
        directory.mkdir(mode=0o700)
        files, counts = payload(directory, settings, demo, args.all_lan)
        print("sing-box check OK", counts)
        if demo:
            out = DIST / "demo"
            out.mkdir(exist_ok=True)
            for name, data in files.items():
                (directory / name).write_bytes(data)
                (directory / name).replace(out / name)
            print("DEMO only. Installation disabled.", out)
            return
        name = "all" if args.all_lan else "pilot"
        output = DIST / f"mudi-sb-{name}-{secrets.token_hex(4)}.tar.gz"
        with output.open("xb") as sink:
            archive(files, sink)
        print(output, "SHA256", digest(output))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, AttributeError, subprocess.CalledProcessError) as error:
        # Do not echo a malformed private config or a subprocess command line.
        print("Build failed:", str(error) if type(error) is ValueError else type(error).__name__,
              file=sys.stderr)
        sys.exit(1)
