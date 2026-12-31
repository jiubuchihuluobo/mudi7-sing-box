"""Offline Linux integration. Launches only in a fresh user-requested net namespace."""
import json
import base64
import hashlib
import secrets
import uuid
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time
import re
import shutil

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "dist/demo"
PROCS = []
PEER = []
WAN = []
V4, V6 = "9.9.9.9", "2606:4700:4700::1111"
CN4, CN6 = "223.5.5.5", "2400:3200::1"


def run(*args, data=None):
    return sp.check_output(list(args), input=data, text=True).strip()


def start(*args):
    p = sp.Popen(args)
    PROCS.append(p)
    return p


def namespace():
    p = start("unshare", "-n", "sleep", "100")
    for _ in range(50):
        if os.stat(f"/proc/{p.pid}/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
            break
        time.sleep(.02)
    else:
        raise RuntimeError("unshare failed")
    return ["nsenter", "-t", str(p.pid), "-n", "--"]


def link(peer, lan, port, num):
    run("ip", "link", "add", lan, "type", "veth", "peer", "name", port)
    run("ip", "link", "set", port, "netns", peer[2])
    run(*peer, "ip", "link", "set", port, "address", f"02:00:00:00:00:0{num+6}")
    run(*peer, "ip", "link", "set", "lo", "up")
    for ns, device, suffix in [([], lan, 1), (peer, port, 2)]:
        run(*ns, "ip", "link", "set", device, "up")
        run(*ns, "ip", "addr", "add", f"10.1.{num}.{suffix}/24", "dev", device)
        run(*ns, "ip", "-6", "addr", "add", f"fd01:{num}::{suffix}/64", "dev", device, "nodad")
    run(*peer, "ip", "route", "add", "default", "via", f"10.1.{num}.1")
    run(*peer, "ip", "-6", "route", "add", "default", "via", f"fd01:{num}::1")


ECHO = """
import socket,select
socks=[]
for fam in (socket.AF_INET, socket.AF_INET6):
 hosts=[(socket.SOCK_STREAM, '0.0.0.0' if fam==2 else '::')]
 hosts.extend((socket.SOCK_DGRAM,ip) for ip in ips if (':' in ip)==(fam==10))
 for typ,host in hosts:
  s=socket.socket(fam,typ)
  if fam==socket.AF_INET6:s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
  s.bind((host,8088))
  if typ==socket.SOCK_STREAM:s.listen()
  socks.append(s)
while True:
 for s in select.select(socks,[],[])[0]:
  if s.type==socket.SOCK_STREAM:
   c,a=s.accept()
   with c:c.recv(99);c.sendall(a[0].encode())
  else:
   b,a=s.recvfrom(99)
   s.sendto(a[0].encode(),a)
"""
CLIENT = """
import socket,sys,struct
addr,typ,port,expected=sys.argv[1:]
s=socket.socket(10 if ':' in addr else 2, 1 if typ=='tcp' else 2)
s.settimeout(1.4 if expected!='DROP' else .4)
msg=addr.encode()
dns=port=='53'
if dns:msg=bytes.fromhex('00a501000001000000000000')+b'\\x03lab\\x07invalid\\x00\\x00\\x01\\x00\\x01'
if dns and typ=='tcp':msg=struct.pack('!H',len(msg))+msg
try:
 s.connect((addr,int(port)));s.sendall(msg);b=s.recv(4096)
 if dns and typ=='tcp':
  while len(b)>=2 and len(b)<2+int.from_bytes(b[:2],'big'):
   more=s.recv(4096)
   if not more:break
   b+=more
 actual=('DNS' if socket.inet_aton('192.0.2.31') in b else 'BAD') if dns else b.decode()
 if not b:actual='DROP'
except OSError:actual='DROP'
if actual!=expected:raise SystemExit(f'{addr} {typ} {port}: expected {expected}, got {actual}')
"""


def probe(dest, via, both=True, port=8088):
    for typ in (["tcp", "udp"] if both else ["tcp"]):
        run(*PEER, sys.executable, "-c", CLIENT, dest, typ, str(port), via)


def setup():
    global PEER, WAN
    assert os.geteuid() == 0
    assert run("ip", "-o", "link", "show").count("mtu ") == 1
    run("ip", "link", "set", "lo", "up")
    run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    PEER, WAN = namespace(), namespace()
    link(PEER, "br-lan", "client", 1)
    link(WAN, "wan0", "server", 2)
    ips = [V4, V6, CN4, CN6]
    for addr in ips:
        run(*WAN, "ip", "addr", "add", addr + ("/128" if ":" in addr else "/32"), "dev", "lo")
    run("ip", "route", "add", "default", "via", "10.1.2.2")
    run("ip", "-6", "route", "add", "default", "via", "fd01:2::2")
    start(*WAN, sys.executable, "-c", "ips="+repr(ips)+"\n"+ECHO)
    for v in ("-4", "-6"):
        run("ip", v, "route", "add", "local", "default", "dev", "lo", "table", "19289")
        run("ip", v, "rule", "add", "pref", "100", "iif", "br-lan", "fwmark",
            "0x40000000/0x40000000", "lookup", "19289")
    run("nft", "-c", "-f", DEMO / "policy.nft")
    for _ in range(2):
        run("nft", "-f", DEMO / "policy.nft")
    run("nft", "-f", "-", data="table inet fw4 {\nchain input {\ntype filter hook input priority 0; policy accept;\n"
        + (DEMO / "input.nft").read_text() + "\niifname \"br-lan\" tcp flags syn drop\n}\n}\n")


def hy2_pair(tmp, core, baseline):
    """Self-contained TLS + QUIC round trip. The client has no direct outbound."""
    key, cert = tmp / "key.pem", tmp / "cert.pem"
    sp.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-subj", "/CN=hy.lab.invalid", "-addext", "subjectAltName=DNS:hy.lab.invalid",
            "-keyout", key, "-out", cert, "-days", "1"], check=True, stderr=sp.DEVNULL)
    der = sp.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    password = secrets.token_urlsafe(24)
    def launch(name, obj):
        cfg = tmp / (name+".json")
        cfg.write_text(json.dumps(obj))
        proc = start(core, "run", "-c", cfg)
        time.sleep(.45)
        assert proc.poll() is None
        return proc

    server = launch("server", {
        "log": {"level": "warn"},
        "inbounds": [dict(type="hysteria2", listen="127.0.0.1", listen_port=18443,
                           users=[dict(name="lab", password=password)],
                           tls=dict(enabled=True, certificate_path=str(cert), key_path=str(key)))],
        "outbounds": [{"type": "direct", "tag": "echo"}]})
    node = next(x for x in json.loads((DEMO / "config.json").read_text())["outbounds"]
                if x["tag"] == "HY2-IPv4")
    node.update(server="127.0.0.1", server_port=18443, password=password)
    node["tls"].update(server_name="hy.lab.invalid", certificate_public_key_sha256=[pin])
    baseline["outbounds"] = [dict(type="selector", tag="LA02", outbounds=[node["tag"]]), node]
    baseline["route"]["final"] = "LA02"
    proc = launch("hy-client", baseline)
    probe(V4, "10.1.2.1")
    probe(V6, "fd01:2::1")
    proc.terminate()
    proc.wait(timeout=5)
    # A different, well-formed pin must not authenticate the same peer.
    node["tls"]["certificate_public_key_sha256"] = [base64.b64encode(bytes(32)).decode()]
    baseline["log"] = {"level": "error", "output": str(tmp / "bad-pin.log")}
    proc = launch("bad-pin", baseline)
    probe(V4, "DROP", both=False)
    assert proc.poll() is None and server.poll() is None
    for p in [proc, server]:
        p.terminate()
        p.wait(timeout=5)
    assert "unrecognized remote public key" in (tmp / "bad-pin.log").read_text()
    print("Local HY2 QUIC + SPKI: dual-stack TCP/UDP OK, mismatched pin blocked", flush=True)
    # Separate VLESS test. REALITY's TLS handshake target stays on loopback.
    tls = start("openssl", "s_server", "-accept", "127.0.0.1:18444", "-cert", cert, "-key", key,
                "-alpn", "h2,http/1.1", "-quiet", "-www")
    _, priv, _, pub = run(core, "generate", "reality-keypair").split()
    user, sid = str(uuid.uuid4()), secrets.token_hex(8)
    reality = dict(enabled=True, private_key=priv, short_id=[sid],
                   handshake=dict(server="127.0.0.1", server_port=18444))
    server = launch("vision-server", {
        "log": {"level": "warn"},
        "inbounds": [dict(type="vless", listen="::1", listen_port=18445,
                           users=[dict(name="lab", uuid=user, flow="xtls-rprx-vision")],
                           tls=dict(enabled=True, server_name="hy.lab.invalid", reality=reality))],
        "outbounds": [{"type": "direct", "tag": "echo"}]})
    node = next(x for x in json.loads((DEMO / "config.json").read_text())["outbounds"]
                if x["tag"] == "REALITY-IPv6")
    node.update(server="::1", server_port=18445, uuid=user)
    node["tls"]["server_name"] = "hy.lab.invalid"
    node["tls"]["reality"].update(public_key=pub, short_id=sid)
    baseline["log"] = {"level": "warn"}
    baseline["outbounds"] = [dict(type="selector", tag="LA02", outbounds=[node["tag"]]), node]
    proc = launch("vision-client", baseline)
    probe(V4, "10.1.2.1")
    probe(V6, "fd01:2::1")
    for p in [proc, server, tls]:
        p.terminate()
        p.wait(timeout=5)
    print("Local VLESS REALITY Vision over IPv6 + XUDP: dual-stack TCP/UDP OK", flush=True)


def integration(tmp):
    core = ROOT / ".work/check-linux"
    run(core, "check", "-D", DEMO, "-c", DEMO / "config.json")
    cfg = json.loads((DEMO / "config.json").read_text())
    cfg.pop("experimental")
    cfg["dns"] = {"servers": [{"type": "hosts", "tag": "test", "predefined": {"lab.invalid": "192.0.2.31"}}]}
    cfg["route"].update(default_domain_resolver="test", rule_set=[], final="lab")
    cfg["outbounds"] = [{"type": "direct", "tag": "lab"}]
    config = tmp / "test.json"
    config.write_text(json.dumps(cfg))
    process = start(core, "run", "-c", config)
    time.sleep(.7)
    assert process.poll() is None
    for proxy, direct, dns, local, via, original in [
        (V4, CN4, "8.8.8.8", "10.1.1.1", "10.1.2.1", "10.1.1.2"),
        (V6, CN6, "2001:4860:4860::8888", "fd01:1::1", "fd01:2::1", "fd01:1::2")]:
        probe(proxy, via)
        probe(direct, original)
        probe(dns, "DNS", port=53)
        probe(local, "DNS", port=53)
        print(proxy, "TCP+UDP: intercepted / CN direct / DNS public + LAN OK", flush=True)
    for table in ("mudi_sb", "mudi_lock"):
        run("nft", "add", "element", "inet", table, "bypass_clients", "{ 02:00:00:00:00:07 }")
    probe(V4, "10.1.1.2")
    probe(V6, "fd01:1::2")
    for table in ("mudi_sb", "mudi_lock"):
        run("nft", "flush", "set", "inet", table, "bypass_clients")
    for v, addr in [("-4", V4), ("-6", V6)]:
        run("ip", v, "route", "del", "local", "default", "dev", "lo", "table", "19289")
        probe(addr, "DROP")
        # Linux can discard a TPROXY-bound skb before the FORWARD hook. Separately
        # simulate a stray marked packet without a socket to exercise that guard.
        family = "ip" if v == "-4" else "ip6"
        run("nft", "insert", "rule", "inet", "mudi_sb", "classify",
            f'iifname "br-lan" {family} daddr {addr} meta mark set 0x40000000 return comment "lab-only"')
        probe(addr, "DROP")
        lines = run("nft", "-a", "list", "chain", "inet", "mudi_sb", "classify").splitlines()
        handle = next(l.split()[-1] for l in lines if 'lab-only' in l)
        run("nft", "delete", "rule", "inet", "mudi_sb", "classify", "handle", handle)
        run("ip", v, "route", "add", "local", "default", "dev", "lo", "table", "19289")
        probe(addr, "10.1.2.1" if v == "-4" else "fd01:2::1")
    process.terminate()
    process.wait(timeout=5)
    probe(V4, "DROP")
    probe(V6, "DROP")
    probe(CN4, "10.1.1.2")
    probe(CN6, "fd01:1::2")
    for name in ["tp4", "tp6", "dns4", "dns6", "no_route", "no_socket", "direct_cn"]:
        stats = run("nft", "list", "counter", "inet", "mudi_lock" if name=="no_route" else "mudi_sb", name)
        assert re.search(r"packets [1-9]", stats), stats
    if os.environ.get("M7_STRESS") == "1":
        service = (DEMO / "service").read_text()
        soft,hard = re.search(r'nofile="(\d+) (\d+)"',service).groups()
        print("UDP test nofile",soft,hard,flush=True)
        process = start("prlimit",f"--nofile={soft}:{hard}","--","env","GOMEMLIMIT=256MiB","GOGC=100",
                        core, "run", "-c", config)
        time.sleep(.6)
        assert process.poll() is None
        print(run(*PEER,sys.executable,"-c",UDP_STRESS,V4,V6,str(process.pid)),flush=True)
        process.terminate()
        process.wait(timeout=6)
    print("bypass, missing route, core exit, direct survival and counters OK")
    replies = run("nft","list","chain","inet","mudi_sb","reply6")
    assert re.search(r"packets [1-9]", replies), replies
    hy2_pair(tmp, core, cfg)
    run("nft", "delete", "table", "inet", "mudi_sb")
    for addr in [V4,V6]:
        probe(addr, "DROP")
        probe(addr, "DROP", port=53)
    print("Independent guard survived classifier loss, TCP/UDP both families OK",flush=True)
    run("nft", "-f", DEMO / "policy.nft")
    if os.environ.get("M7_BENCH") == "1":
        from sniff_bench import compare
        compare(core, json.loads(config.read_bytes()), tmp, PEER, WAN, start, run)


UDP_STRESS = """
import resource,socket,sys,os
soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE,(max(soft,10000),hard))
held=[]
def echo(s,want):
 s.send(b'pressure')
 assert s.recv(48)==want
for ip,want,fam in [(sys.argv[1],b'10.1.2.1',socket.AF_INET),
                    (sys.argv[2],b'fd01:2::1',socket.AF_INET6)]:
 first=len(held)
 for _ in range(4160):
  s=socket.socket(fam,socket.SOCK_DGRAM)
  s.settimeout(2)
  s.connect((ip,8088))
  held.append(s)
  echo(s,want)
 echo(held[first],want)
 echo(held[-1],want)
 print('UDP stress',fam.name,'4160 distinct sources and two retests OK')
fdcount=len(os.listdir('/proc/'+sys.argv[3]+'/fd'))
print('UDP core fd count',fdcount)
limit=int(next(l.split()[3] for l in open('/proc/'+sys.argv[3]+'/limits') if l.startswith('Max open files')))
assert fdcount<limit, 'no fd headroom'
print(next(l.strip() for l in open('/proc/'+sys.argv[3]+'/status') if l.startswith('VmHWM:')))
"""


if __name__ == "__main__":
    if "--isolated" not in sys.argv:
        assert sys.platform == "linux" and os.geteuid() == 0
        os.chdir(ROOT)
        tools = ROOT / ".work/nftroot/usr"
        if tools.is_dir():
            os.environ["PATH"] = f"{tools}/sbin:" + os.environ["PATH"]
            os.environ["LD_LIBRARY_PATH"] = str(tools / "lib/x86_64-linux-gnu")
        os.execvp("unshare", ["unshare", "-n", "--pid", "--fork", "--mount-proc", "--kill-child",
                            sys.executable, "-B", str(Path(__file__).resolve()), "--isolated"])
    assert os.getpid() == 1 and os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net")
    try:
        with tempfile.TemporaryDirectory(dir=ROOT / ".work") as tmp:
            if Path("/proc/config.gz").is_file():
                import gzip
                if b"# CONFIG_NFT_SOCKET is not set" in gzip.open("/proc/config.gz").read():
                    print("WSL lacks NFT_SOCKET. Only the isolated fixture omits socket transparent; test original on target.",flush=True)
                    DEMO = shutil.copytree(DEMO,Path(tmp)/"wsl-demo")
                    for f in ["policy.nft","input.nft","control"]:
                        p = DEMO / f
                        p.write_text(p.read_text().replace("socket transparent 1","" if f!="control" else "meta l4proto"))
            setup()
            integration(Path(tmp))
            if os.environ.get("M7_LIFECYCLE") == "1":
                from lifecycle import lifecycle
                lifecycle(ROOT, Path(tmp), run, DEMO)
    finally:
        if shutil.which("nft"):
            if "mudi_sb" in run("nft", "list", "tables"):
                sp.run(["nft", "list", "counters", "table", "inet", "mudi_sb"])
        for p in reversed(PROCS):
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=4)
