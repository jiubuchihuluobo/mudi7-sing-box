"""Run from netns.py only, never on live traffic. Same two veth hops for both arms."""
import copy
import json
import os
import sys
import time


def compare(core, cfg, tmp, lan, wan, start, run):
    assert os.getpid()==1 and os.geteuid()==0
    listener = start(*wan,sys.executable,"-c", """
import socket
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("9.9.9.9",443))
s.listen()
while True:
 c,_=s.accept()
 with c:
  c.settimeout(2)
  try:
   c.sendall(b'hello')
   if c.recv(64): c.sendall(b'ok')
  except OSError:pass
""")
    test = """
import socket,sys,time
for first in (True,False):
 times=[]
 for _ in range(4):
  a=time.monotonic()
  with socket.create_connection(('9.9.9.9',443),timeout=3) as c:
   if not first:c.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n')
   inp=c.makefile('rb')
   assert inp.read(5)==b'hello'
   if first:c.sendall(b'after')
   assert inp.read(2)==b'ok'
   times.append((time.monotonic()-a)*1000)
 print(sum(sorted(times)[1:3])/2)
"""
    result = {k:[] for k in ("sniff","plain")}
    for _ in range(5):
        for k in result:
            conf = copy.deepcopy(cfg)
            if k=="sniff":
                conf["route"]["rules"].append(dict(inbound=["tp4","tp6"],port=[80,443],action="sniff",
                                                       sniffer=["http","tls","quic"],timeout="200ms"))
                conf["dns"]["reverse_mapping"]=True
            path=tmp/"bench.json"
            path.write_text(json.dumps(conf))
            p=start(core,"run","-c",path)
            try:
                time.sleep(.35)
                assert p.poll() is None and listener.poll() is None
                times=run(*lan,sys.executable,"-c",test)
                result[k].append([round(float(x),3) for x in times.split()])
            finally:
                p.terminate()
                p.wait(timeout=5)
    listener.terminate()
    listener.wait(timeout=5)
    print("BENCH server-speaks-first and immediate HTTP, ms",json.dumps(result),flush=True)
