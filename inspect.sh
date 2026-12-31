#!/bin/sh
# Run on the E5800 via stdin. No changes, active traffic tests or access to credentials.
echo "=== mudi-sb snapshot ==="
date -Iseconds
if [ -x /etc/mudi-sb/control ]; then
    /etc/mudi-sb/control status || echo 'NOT READY'
fi
for family in 4 6; do
    echo "IPv$family"
    /sbin/ip "-$family" rule show | grep -E '(^100:|lookup 19289|iif lo)' || :
    /sbin/ip "-$family" route show table 19289 2>/dev/null || :
    /sbin/ip "-$family" route show default | awk '{for(i=1;i<=NF;i++) if ($i=="dev") print "default:", $(i+1)}'
done
nft list chain inet fw4 input 2>/dev/null | grep 'm7-sb-' || :
grep -E 'MemTotal|MemAvailable|SwapTotal' /proc/meminfo
for p in $(pidof sing-box 2>/dev/null); do
    grep -E 'Threads|VmRSS|VmHWM' "/proc/$p/status"
    grep 'Max open files' "/proc/$p/limits"
    echo "open files $(ls "/proc/$p/fd" | wc -l)"
done
grep -E 'NET_RX|NET_TX' /proc/softirqs
grep '^Udp:' /proc/net/snmp
grep -E '^Udp6(RcvbufErrors|SndbufErrors|InErrors)' /proc/net/snmp6
for f in /proc/sys/net/core/rmem_max /proc/sys/net/core/wmem_max /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_max; do
    [ ! -r "$f" ] || echo "$f $(cat "$f")"
done
for key in current_now voltage_now capacity status temp; do
    f="/sys/class/power_supply/cw221X-bat/$key"
    [ ! -r "$f" ] || echo "$key $(cat "$f")"
done
exit 0
