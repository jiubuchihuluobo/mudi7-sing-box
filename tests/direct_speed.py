import os
import ipaddress,socket,struct,http.client,sys,ssl,hashlib,time,json,statistics,concurrent.futures
def local():
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
  s.connect((os.environ.get("MUDI_ROUTER", "192.168.8.1"),53))
  return s.getsockname()[0]
def transfer(ip,host,url,count):
 t0=time.perf_counter()
 with socket.create_connection((ip,443),timeout=10,source_address=(local(),0)) as sock,ssl.create_default_context().wrap_socket(sock,server_hostname=host) as f:
  f.sendall(f"GET {url} HTTP/1.1\r\nHost: {host}\r\nRange: bytes=0-{count-1}\r\nConnection: close\r\n\r\n".encode())
  r=http.client.HTTPResponse(f);r.begin()
  assert r.status in (200,206), r.status
  b=r.read(count); secs=time.perf_counter()-t0
  assert len(b)==count, len(b)
  return [round(8*len(b)/secs/1e6,3),hashlib.sha256(b).hexdigest()[:12]]
if __name__=="__main__":
 vals=[]
 for i in range(5):
  try:vals.append(transfer("202.141.176.110","mirrors.ustc.edu.cn","/debian/ls-lR.gz",2097152))
  except Exception as e:print('error',type(e).__name__,str(e)[:30])
 print("body checked, Mbit/s",vals)
 assert len(vals)==5 and len(set(x[1] for x in vals))==1
 v=[x[0] for x in vals]
 print("median/min/max",statistics.median(v),min(v),max(v))
