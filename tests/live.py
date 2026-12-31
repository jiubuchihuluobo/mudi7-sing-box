"""Small, bounded LAN acceptance probes. Supply the expected IPs in memory."""
import concurrent.futures
import http.client
import ipaddress
import os
import socket
import ssl
import struct
import subprocess
from pathlib import Path


def dns(server, name, rr=1, tcp=False, timeout=7):
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    query = struct.pack("!HHHHHH", int.from_bytes(os.urandom(2),"big"), 256,1,0,0,0)
    query += b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    query += bytes([0])+struct.pack("!HH",rr,1)
    with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server,53))
        if tcp:
            sock.sendall(struct.pack("!H",len(query))+query)
            stream = sock.makefile("rb")
            reply = stream.read(int.from_bytes(stream.read(2),"big"))
        else:
            sock.send(query)
            reply = sock.recv(4096)
    assert len(reply)>=12 and reply[:2]==query[:2] and reply[2]&128
    assert reply[12:len(query)].lower()==query[12:].lower()
    return reply[3]&15, int.from_bytes(reply[6:8],"big")


def trace(family, udp=False):
    addr = "1.1.1.1" if family==4 else "2606:4700:4700::1111"
    host = addr if family==4 else f"[{addr}]"
    if udp:
        check = Path(__file__).resolve().parents[1]/"assets"/"check.exe"
        p = subprocess.run([check,"tools","fetch","-c","stdin","-o","probe",
                            "http3://"+host+"/cdn-cgi/trace"],
                           input=b'{"outbounds":[{"type":"direct","tag":"probe"}]}',
                           capture_output=True,timeout=12)
        if p.returncode:
            raise ConnectionError("HTTP/3")
        body = p.stdout
    else:
        with socket.create_connection((addr,443),timeout=8) as raw, \
                ssl.create_default_context().wrap_socket(raw,server_hostname=addr) as tls:
            tls.sendall(f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            r = http.client.HTTPResponse(tls)
            r.begin()
            assert r.status==200
            body = r.read(4096)
    fields = dict(line.split("=",1) for line in body.decode().splitlines() if "=" in line)
    assert not udp or fields["http"]=="http/3"
    return str(ipaddress.ip_address(fields["ip"]))


def matrix(expected, *, full=True):
    cases = {}
    for family in (4,6):
        for udp in (False, True):
            tag = ("h3-" if udp else "tcp-")+str(family)
            cases[tag] = lambda f=family,u=udp: trace(f,u)==expected[f]
    if full:
        for srv in [os.environ.get("MUDI_ROUTER", "192.168.8.1"), "8.8.8.8", "2001:4860:4860::8888"]:
            for tcp in (False,True):
                for name, rr in [("www.baidu.com",1),("example.com",28),
                                 ("printer",1),("random.home.arpa",1)]:
                    label = f"{srv} {'tcp' if tcp else 'udp'} {name}"
                    cases[label] = lambda a=srv,n=name,t=tcp,q=rr: verify_dns(a,n,q,t)
    def probe(k):
        try:
            return "ok" if cases[k]() else "unexpected"
        except Exception as exc:
            return type(exc).__name__
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        results=dict(zip(cases,pool.map(probe,cases)))
    errors = {k:v for k,v in results.items() if v!="ok"}
    print("LAN passed",len(cases)-len(errors),"/",len(cases),"errors",errors)
    return not errors


def verify_dns(server,name,rr,tcp):
    code, count = dns(server,name,rr,tcp)
    if name in ("printer", "random.home.arpa"):
        return code==3 and count==0
    return code==0 and count>0
