"""Compare a single direct mirror connection with and without the LAN classification cost.

Callable only with an existing authenticated router SSH session. Pin the experimental
return rules to one already-direct destination and an already-bound TCP source port.
No other traffic or policy is changed. A timed cleanup runs even on disconnect.
"""
import hashlib
import http.client
import ipaddress
import socket
import ssl
import time

TARGET = "202.141.176.110"
HOST = "mirrors.ustc.edu.cn"
SIZE = 2 * 1024 * 1024


def measure(session, pc, bypass):
    ipaddress.IPv4Address(pc)
    with socket.socket() as sock:
        sock.bind((pc,0))
        sock.settimeout(7)
        port = sock.getsockname()[1]
        mark = "m7sample" + str(port)
        tables = [("mudi_sb","classify"),("mudi_lock","guard")]
        expr = f'iifname "br-lan" ip saddr {pc} ip daddr {TARGET} tcp sport {port} tcp dport 443 counter return comment "{mark}"'
        additions = "\n".join(f"insert rule inet {tab} {chain} {expr}" for tab,chain in tables)
        command = f"""set -eu
exec 9>/var/run/mudi-sb/net.lock
flock -x 9
nft get element inet mudi_sb cn4 '{{ {TARGET} }}' >/dev/null
remove() {{
    for pair in 'mudi_sb classify' 'mudi_lock guard'; do
        nft -a list chain inet $pair | awk -v pair="$pair" '/comment "{mark}"/ {{print "delete rule inet "pair" handle "$NF}}' | nft -f -
    done
}}
if [ {int(bypass)} = 1 ]; then
    trap remove EXIT
    nft -f - <<'RULES'
{additions}
RULES
fi
echo READY
timeout 12 cat >/dev/null || :
if [ {int(bypass)} = 1 ]; then
    nft list chain inet mudi_sb classify | grep 'comment "{mark}"' | grep -q 'packets [1-9]'
    nft list chain inet mudi_lock guard | grep 'comment "{mark}"' | grep -q 'packets [1-9]'
fi
"""
        i,o,e = session.exec_command(command,timeout=25)
        if o.readline().strip()!="READY":
            raise RuntimeError("direct-path precondition")
        try:
            t0 = time.perf_counter()
            sock.connect((TARGET,443))
            with ssl.create_default_context().wrap_socket(sock,server_hostname=HOST) as f:
                f.sendall(f"GET /debian/ls-lR.gz HTTP/1.1\r\nHost: {HOST}\r\nRange: bytes=0-{SIZE-1}\r\nConnection: close\r\n\r\n".encode())
                resp=http.client.HTTPResponse(f)
                resp.begin()
                assert resp.status == 206
                body=resp.read(SIZE)
                duration=time.perf_counter()-t0
                assert len(body)==SIZE
        finally:
            i.close()
            assert o.channel.recv_exit_status()==0, "counter validation or cleanup failed"
        return [round(8*SIZE/duration/1e6,3),hashlib.sha256(body).hexdigest()[:12]]


def compare(session, pc):
    samples=[]
    # Two groups of five pairs. The second starts with the other arm.
    for j in range(10):
        for b in (j%2==0, j%2!=0):
            sample = ["direct-control" if b else "production", *measure(session, pc, b)]
            print(sample,flush=True)
            samples.append(sample)
    assert len({x[-1] for x in samples})==1
    return samples
