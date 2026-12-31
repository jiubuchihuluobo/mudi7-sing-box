"""Use real nft, ip, the core and control in netns.py. Stub only the board, fw4 and init layer."""
import os
from pathlib import Path
import subprocess as sp
import shutil
import time
import shlex
import tarfile
import sys


def lifecycle(root, work, run, demo):
    # Reached only after integration() in the throw-away namespace.
    assert os.getpid() == 1 and work.is_relative_to(root / ".work")
    for table in ("mudi_sb","mudi_lock"):
        run("nft", "delete", "table", "inet", table)
    run("nft", "flush", "chain", "inet", "fw4", "input")
    for v in ("-4", "-6"):
        run("ip", v, "rule", "del", "pref", "100", "iif", "br-lan", "fwmark", "0x40000000/0x40000000", "lookup", "19289")
        run("ip", v, "route", "del", "local", "default", "dev", "lo", "table", "19289")
    lab = work / "stage"
    lab.mkdir()
    shell = root / ".work/nftroot/usr/bin/busybox"
    rom = root / ".work/rom"
    if not shell.exists() or not (rom/"bin/busybox").exists():
        raise SystemExit("Lifecycle requires the local BusyBox and ROM fixture")
    for name in ("input.nft", "policy.nft", "geosite-cn.srs", "config.json"):
        shutil.copyfile(demo / name, lab / name)
    shutil.copyfile(root / ".work/check-linux", lab / "sing-box")
    (lab / "sing-box").chmod(0o700)
    (lab / "mode").write_text("pilot\n")
    (lab / "SHA256SUMS").write_text(run("sha256sum", lab/"policy.nft", lab/"config.json")+"\n")

    def exe(name, body):
        p = lab / name
        p.write_text("#!/bin/sh\nset -e\n" + body)
        p.chmod(0o700)
    env = os.environ.copy()
    env.update(LAB=str(lab), PATH=str(lab)+":"+env["PATH"])
    exe("netstat", f'exec qemu-aarch64 -L {shlex.quote(str(rom))} {shlex.quote(str(rom/"bin/busybox"))} netstat "$@"\n')
    # These target-only health commands must never run in the isolated lab.
    for tool in ("curl", "jsonfilter", "nslookup"):
        exe(tool, "exit 99\n")
    exe("start-stop-daemon", f'exec {shlex.quote(str(shell))} start-stop-daemon "$@"\n')
    exe("fw4", r'''
[ ! -f "$LAB/badfw" ] || exit 1
if [ -f "$LAB/fail-once" ]; then
    mv "$LAB/fail-once" "$LAB/first-fw4-failed"
    exit 1
fi
nft flush chain inet fw4 input
if [ -e "$LAB/hook" ]; then
    sed 's/^iifname/add rule inet fw4 input iifname/' "$LAB/hook" | nft -f -
fi
''')
    exe("init", r'''
case "$1" in
    enabled) test -e "$LAB/enabled";;
    enable) touch "$LAB/enabled";;
    disable) rm -f "$LAB/enabled";;
    start)
        "$LAB/control" arm
        "$LAB/control" launch >"$LAB/log" 2>&1 &
        echo $! >"$LAB/pid"
        sleep 1
        ;;
    stop)
        if [ -s "$LAB/pid" ]; then
            kill "$(cat "$LAB/pid")" || :
            rm "$LAB/pid"
        fi;;
esac
''')
    ctl = (demo/"control").read_text()
    # Ubuntu's /bin/sh is dash. Match OpenWrt's ash for nested calls and timer.
    ctl = ctl.replace("#!/bin/sh", f"#!{shell} ash", 1)
    ctl = ctl.replace("-x /bin/sh --", f'-x "{shell}" -- ash')
    shutil.copyfile(lab/"init",lab/"service")
    ctl = ctl[:ctl.index("    grep -qi E5800")] + ctl[ctl.index("    [ \"$(cat mode)"):]
    for before, after in [("/bin/netstat", "$LAB/netstat"), ("/etc/init.d/mudi-sb", "$LAB/init"), ("/var/run/mudi-sb", "$LAB/run"),
                         ("/etc/rc.d/S12mudi-sb", "$LAB/enabled"),
                         ("/usr/share/nftables.d/chain-pre/input/92-mudi-sb.nft", "$LAB/hook"),
                         ("/etc/mudi-sb", "$LAB"), ("sleep 180", "sleep ${LAB_EXPIRY:-180}")]:
        ctl = ctl.replace(before, after)
    assert "/etc/" not in ctl and "/usr/share/" not in ctl and "/var/run/" not in ctl
    (lab / "control").write_text(ctl)
    (lab / "control").chmod(0o700)

    def call(*args):
        print("stage",args,round(time.monotonic()),flush=True)
        sp.run([shell, "ash", lab / "control", *args], check=True, env=env, timeout=45)

    (lab/"fail-once").touch()
    call("trial")
    assert (lab/"first-fw4-failed").exists()
    call("status")
    print("Recovered from first fw4 initialization failure",flush=True)
    bundle = work / "demo-api.tar.gz"
    with tarfile.open(bundle, "w:gz") as archive:
        archive.add(lab / "config.json", arcname="mudi-sb/config.json")
    result = run(sys.executable, root / "selector.py", bundle, "--choose", "REALITY-IPv4")
    assert "LA02 REALITY-IPv4" in result
    print("Clash API selector switched and re-read", flush=True)
    call("refresh")
    run("ip", "-6", "rule", "del", "pref", "100")
    call("tick")
    def rejected(*args):
        p = sp.run([shell,"ash",lab / "control",*args],env=env,timeout=55,capture_output=True,text=True)
        assert p.returncode != 0, (args,"incorrectly passed")
    run("nft","flush","chain","inet","mudi_sb","classify")
    rejected("status")
    rejected("confirm")
    call("tick")
    call("status")
    run("nft","delete","table","inet","mudi_sb")
    rejected("status")
    call("tick")
    run("nft","flush","chain","inet","mudi_lock","guard")
    rejected("status")
    call("tick")
    run("nft","delete","table","inet","mudi_lock")
    call("tick")
    run("nft","flush","set","inet","mudi_sb","cn6")
    rejected("status")
    call("deep")
    call("status")
    call("confirm")
    (lab / "badfw").touch()
    rejected("rollback")
    assert "mudi_" not in run("nft","list","tables")
    for family in ("-4","-6"):
        assert "19289" not in run("ip",family,"rule")
        assert "19289" not in run("ip",family,"route","show","table","all")
    (lab / "badfw").unlink()
    call("rollback")
    call("rollback")
    # Python is PID 1 here. Reap exited fixture daemons as procd would.
    while os.waitpid(-1, os.WNOHANG)[0]:
        pass
    assert "mudi_sb" not in run("nft", "list", "tables")
    assert not (lab / "enabled").exists()
    env["LAB_EXPIRY"] = "14"
    call("trial")
    for _ in range(45):
        if not (lab / "run/trial").exists():
            break
        time.sleep(1)
    assert not (lab / "run/trial").exists(), "timer failed to roll back"
    assert "mudi_sb" not in run("nft", "list", "tables")
    for v in ("-4", "-6"):
        assert "19289" not in run("ip", v, "rule")
        assert "19289" not in run("ip", v, "route", "show", "table", "all")
    print("trial, refresh, repair, confirm, repeat rollback, timeout OK")
