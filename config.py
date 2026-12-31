"""Generate sing-box 1.14.12 configuration. Node credentials never enter shell templates."""
import base64
import ipaddress as ip
import re
import uuid


def require(condition, message):
    if not condition:
        raise ValueError(message)


def endpoint(node, demo):
    kind = node["type"]
    fields = {"type", "tag", "server", "port", "sni"}
    require(kind in ("hysteria2", "vless"), "节点类型必须为 hysteria2 或 vless")
    fields |= ({"password", "spki_base64"} if kind == "hysteria2" else
               {"uuid", "public_key", "short_id", "fingerprint"})
    require(set(node) == fields, "节点字段和示例不一致")
    require(all(type(v) is str and v.strip() for k, v in node.items() if k not in ("port", "short_id")),
            "节点字段不可为空")
    require(re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", node["tag"]), "节点名只接受字母、数字、横线和下划线")
    server = ip.ip_address(node["server"])
    require("%" not in node["server"] and (demo or (server.is_global and not server.is_multicast)),
            "服务器须为公网 IP，禁止示例及内网地址")
    require(type(node["port"]) is int and 1 <= node["port"] <= 65535, "端口无效")
    name = node["sni"].lower()
    labels = name.split(".")
    require(len(name) <= 253 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                                      for s in labels)
            and not labels[-1].isdigit() and (len(labels) > 1 or kind == "hysteria2")
            and (demo or labels[-1] != "invalid"), "SNI 无效")
    tls = dict(enabled=True, server_name=name)
    out = dict(type=kind, tag=node["tag"], server=str(server), server_port=node["port"], tls=tls)
    if kind == "hysteria2":
        pin = base64.b64decode(node["spki_base64"], validate=True)
        require(len(pin) == 32 and (demo or any(pin)), "需要服务端 SPKI 的 SHA-256 标准 Base64")
        require(demo or node["password"] != "EXAMPLE-ONLY", "请替换示例密码")
        tls["certificate_public_key_sha256"] = [node["spki_base64"]]
        out.update(password=node["password"], bbr_profile="standard")
    else:
        uid = uuid.UUID(node["uuid"])
        key = node["public_key"]
        require(re.fullmatch(r"[a-zA-Z0-9_-]{43}", key), "REALITY 公钥格式应为无填充 Base64URL")
        raw = base64.urlsafe_b64decode(key + "=")
        require(demo or (uid.int and str(uid) != "00000000-0000-4000-8000-000000000000"
                         and any(raw) and raw != b"\x09" + bytes(31)), "请替换示例 UUID 和 REALITY 公钥")
        require(re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", node["short_id"]), "short_id 最多 8 字节")
        tls.update(utls=dict(enabled=True, fingerprint=node["fingerprint"]),
                   reality=dict(enabled=True, public_key=key, short_id=node["short_id"]))
        out.update(uuid=str(uid), flow="xtls-rprx-vision", packet_encoding="xudp")
    return out


def lan_api_service(options):
    require(isinstance(options, dict) and type(options.get("listen")) is str,
            "lan_api.listen 必须是主 LAN 的 IPv4 地址")
    address = ip.IPv4Address(options["listen"])
    require(any(address in ip.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")),
            "远程控制只允许 RFC 1918 私网地址")
    service = dict(type="api", tag="ios-lan", listen=str(address), listen_port=19091,
                   bind_interface="br-lan", dashboard=False,
                   access_control_allow_origin=[f"http://{address}:19091"],
                   access_control_allow_private_network=False)
    if set(options) == {"listen", "secret"}:
        key = options["secret"]
        require(isinstance(key, str) and key.isascii() and key.isprintable() and key.strip() == key and key,
                "lan_api.secret 必须是非空可打印 ASCII 字符串，首尾不能有空格")
        service["secret"] = key
    else:
        require(set(options) == {"listen", "allow_unauthenticated"} and options["allow_unauthenticated"] is True,
                "请设置 lan_api.secret 或明确允许免密管理")
    return service


def configuration(settings, secret, demo=False):
    require(isinstance(settings["nodes"], list) and settings["nodes"], "至少配置一个真实节点")
    nodes = [endpoint(n, demo) for n in settings["nodes"]]
    tags = [n["tag"] for n in nodes]
    require(len(set(tags)) == len(tags) and not {"AUTO", "LA02", "DIRECT"}.intersection(tags),
            "节点名重复或使用保留名称")
    require(settings["default"] in tags + ["AUTO"], "默认节点不存在")
    ins = []
    for family, addr, port, dns in [(4, "0.0.0.0", 12345, 1053), (6, "::", 12346, 1054)]:
        ins.append(dict(type="tproxy", tag=f"tp{family}", listen=addr, listen_port=port,
                        udp_timeout="120s", udp_mapping="address_and_port_dependent", udp_nat_max=4096))
        ins.append(dict(type="direct", tag=f"dns{family}", listen=addr, listen_port=dns))
    cfg = {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": ins,
        "outbounds": [
            dict(type="selector", tag="LA02", outbounds=tags + ["AUTO"],
                 default=settings["default"], interrupt_exist_connections=False),
            dict(type="urltest", tag="AUTO", outbounds=tags, interval="5m", tolerance=80,
                 idle_timeout="30m", interrupt_exist_connections=False,
                 url="https://www.gstatic.com/generate_204"),
            dict(type="direct", tag="DIRECT"), *nodes],
        "dns": {
            "servers": [
                dict(type="udp", tag="local", server="127.0.0.1", server_port=53),
                dict(type="https", tag="cn", server="223.5.5.5",
                     tls=dict(enabled=True, server_name="dns.alidns.com")),
                dict(type="https", tag="global", server="1.1.1.1", detour="LA02",
                     tls=dict(enabled=True, server_name="cloudflare-dns.com"))],
            "rules": [
                # Terminate mDNS, unqualified names and non-public reverse zones here.
                dict(domain_regex=[r"^[^.]+$"],
                     domain_suffix=["local", "home.arpa", "localhost", "invalid", "test",
                                    "254.169.in-addr.arpa", "0.in-addr.arpa",
                                    "2.0.192.in-addr.arpa", "100.51.198.in-addr.arpa",
                                    "113.0.203.in-addr.arpa", "255.255.255.255.in-addr.arpa",
                                    ".".join("0"*32)+".ip6.arpa", "1."+"0."*31+"ip6.arpa",
                                    *[f"{v}.100.in-addr.arpa" for v in range(64,128)],
                                    *[f"{v}.e.f.ip6.arpa" for v in "89ab"]],
                     action="predefined", rcode="NXDOMAIN"),
                dict(domain_suffix=["lan", "10.in-addr.arpa", "168.192.in-addr.arpa",
                                    "127.in-addr.arpa", "d.f.ip6.arpa", "c.f.ip6.arpa",
                                    *[f"{v}.172.in-addr.arpa" for v in range(16, 32)]],
                     domain=["console.gl-inet.com"], action="route", server="local"),
                dict(rule_set=["geosite-cn"], action="route", server="cn")],
            "final": "global", "cache_capacity": 8192, "timeout": "5s"},
        "route": {
            "default_domain_resolver": "cn",
            "rule_set": [dict(type="local", tag="geosite-cn", format="binary", path="geosite-cn.srs")],
            "rules": [
                dict(inbound=["dns4", "dns6"], action="hijack-dns")],
            "final": "LA02"},
        "experimental": {
            "cache_file": {"enabled": True, "path": "state.db"},
            "clash_api": {"external_controller": "127.0.0.1:19090", "secret": secret,
                          "access_control_allow_origin": ["http://127.0.0.1:19090"]}}
    }
    if "lan_api" in settings:
        cfg["services"] = [lan_api_service(settings["lan_api"])]
    return cfg
