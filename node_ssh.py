"""Check an operator-supplied OpenSSH alias with compatible systemd credentials."""
import argparse
import io
import json
import re
import secrets
import subprocess
import tempfile
from pathlib import Path

import build
from config import configuration, require

# Only the client parameters cross SSH. The REALITY private key stays on the VPS.
READ = r"""
import base64, hashlib, ipaddress, json, re
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import x25519

hy = Path('/run/credentials/hysteria-server.service/config.yaml').read_text()
xr = json.loads(Path('/run/credentials/xray.service/config.json').read_bytes())

def scalar(section, key):
    # Intentionally accept only the simple scalar style used by this installation.
    active = False
    for raw in hy.splitlines():
        if re.match('^[A-Za-z]', raw):
            active = raw.split(':', 1)[0] == section
        elif active and raw.lstrip().startswith(key + ':'):
            val = raw.split(':', 1)[1].strip()
            if val.startswith('"'):
                return json.loads(val)
            if val.startswith("'") and val.endswith("'"):
                return val[1:-1].replace("''", "'")
            if not re.search(r'\s|^[:!&*|>{\[]', val):
                return val
    raise ValueError('unsupported credential format')

cert = x509.load_pem_x509_certificate(Path(scalar('tls', 'cert')).read_bytes())
names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
sni, = names.get_values_for_type(x509.DNSName)
pin = hashlib.sha256(cert.public_key().public_bytes(ser.Encoding.DER,
                      ser.PublicFormat.SubjectPublicKeyInfo)).digest()
if not re.search(r'(?m)^listen: +.*?[:]?443[\x27\x22 ]*$',hy) or scalar('auth','type') != 'password':
    raise ValueError('unknown listener')
nodes = {}
for inbound in xr['inbounds']:
    addr = ipaddress.ip_address(inbound['listen'])
    stream = inbound['streamSettings']
    user, = inbound['settings']['users']
    if (inbound['protocol'] != 'vless' or stream['network'] != 'tcp' or
        stream['security'] != 'reality' or user['flow'] != 'xtls-rprx-vision' or
        addr not in names.get_values_for_type(x509.IPAddress)):
        raise ValueError('changed endpoints')
    reality = stream['realitySettings']
    raw = base64.urlsafe_b64decode(reality['privateKey'] + '===')
    pub = x25519.X25519PrivateKey.from_private_bytes(raw).public_key()
    pub = pub.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    nodes['REALITY-IPv'+str(addr.version)] = dict(
        type='vless', server=str(addr), port=inbound['port'], sni=reality['serverNames'][0],
        fingerprint='chrome', uuid=user['id'], public_key=base64.urlsafe_b64encode(pub).decode().rstrip('='),
        short_id=reality['shortIds'][0])
    nodes['HY2-IPv'+str(addr.version)] = dict(
        type='hysteria2', server=str(addr), port=443, sni=sni,
        password=scalar('auth','password'), spki_base64=base64.b64encode(pin).decode())
print(json.dumps(nodes))
"""


def settings(clients, host):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", host), "Invalid SSH host alias")
    proc = subprocess.run([
        "ssh", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oUpdateHostKeys=no",
        "-oControlPath=none", "-oClearAllForwardings=yes", "-oForwardAgent=no",
        "-oConnectTimeout=8", host, "python3 -B -"],
        input=READ.encode(), capture_output=True, timeout=30)
    require(proc.returncode == 0, "VPS verification or node read failed")
    nodes = json.loads(proc.stdout)
    template = json.loads((build.ROOT / "settings.example.json").read_bytes())
    template["clients"] = clients
    template["nodes"] = [dict(tag=n["tag"], **nodes[n["tag"]]) for n in template["nodes"]]
    require(len(nodes) == len(template["nodes"]) == 4, "unexpected node set")
    configuration(template, secrets.token_urlsafe(32))
    return template


def package(settings, *, all_lan):
    with tempfile.TemporaryDirectory() as workspace:
        files, counts = build.payload(Path(workspace), settings, False, all_lan)
    data = io.BytesIO()
    build.archive(files, data)
    return data.getvalue(), counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="Verified OpenSSH host alias")
    args = parser.parse_args()
    try:
        settings([], args.host)
    except Exception as error:
        raise SystemExit("Node validation failed: " + type(error).__name__) from None
    print("Four endpoints verified via SSH. No package written.")
