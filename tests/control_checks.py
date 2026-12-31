"""Exercise the shipping control functions in the ROM ash, with read-only input stubs."""
from pathlib import Path
import subprocess as sp

ROOT = Path(__file__).resolve().parents[1]
ctl = (ROOT/"router/control").read_text()
rom = ROOT/".work/rom"
cmd = ["qemu-aarch64","-L",rom,rom/"bin/busybox","ash","-c"]


def run(fn, sh, success):
    start = ctl.index("\n"+fn+"() {")
    end = ctl.index("\n}",start)
    code = ctl[start:end+2]+"\n"+sh
    proc = sp.run(cmd+[code], cwd=ROOT, text=True, capture_output=True)
    assert (proc.returncode==0)==success, (fn,proc.returncode,sh[-120:],proc.stderr[:200])


def checks():
    for line, ok in [
        ("fwmark 0x20000000/0x20000000 lookup 15",False),
        ("fwmark 0x0/0x60000000 lookup 15",False),
        ("fwmark 0x40000000/0x40000000 lookup 15",False),
        ("meta mark set 0x80000000",True),
        ("ct mark set 0x30000000",False),
        ("ct mark set ct mark & 0x9fffffff",False),
        ("ct mark set ct mark & 0xffff0fff",True),
        ("ct mark set 1073741824",False),
        ("meta mark & 0x60000000 == 0x0",False),
        ("flow add @ft",False),
        ("fwmark 0x8000/0xf000 lookup 10",True)]:
        run("compat","R=/proc\nip(){ :; }\nnft(){ echo '"+line+"'; }\ncompat",ok)
    for gap in ("", " [detached]"):
        run("verify_routes",r'''
die(){ exit 1; }
ip(){ if [ "$1" = link ]; then echo '<UP,LOWER_UP>'; else echo 'local default dev lo'; fi; }
routes(){ echo 'local default dev lo'; }
rules(){ echo '100: from all fwmark 0x40000000/0x40000000 iif br-lan'''+gap+''' lookup 19289'; }
verify_routes
''',not gap)
    for addr in (":::","0.0.0.0:"):
        run("ready",r'''
D=/safe
pidof(){ echo 123; }
readlink(){ echo /safe/sing-box; }
netstat(){
    for p in 0.0.0.0:12345 0.0.0.0:1053 ADDR1054 ADDR12346; do
        echo tcp 0 0 "$p" dummy 123/sing-box
        echo udp 0 0 "$p" dummy 123/sing-box
    done
    echo tcp 0 0 127.0.0.1:19090 dummy 123/sing-box
}
ready
'''.replace("ADDR",addr),addr==":::")
    print("ROM ash: 11 mark/offload cases, attached/detached routes, dual-stack/v4-only listeners OK")


if __name__=="__main__":
    checks()
