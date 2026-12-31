#!/bin/sh
# Invoked after extracting mudi-sb/ into a private directory.
set -eu
umask 077
cd "$(dirname "$0")"
case "$(cat mode)" in pilot|all) ;; *) echo "Demo: installation disabled" >&2; exit 1;; esac
[ "$(id -u)" = 0 ] || exit 1
sha256sum -cs SHA256SUMS || { echo "Checksum failure" >&2; exit 1; }
sh ./control preflight
[ "${1:-}" != check ] || exit 0
[ "$#" = 0 ] || exit 2
for p in /etc/mudi-sb /etc/init.d/mudi-sb; do
    if [ -e "$p" ] || [ -L "$p" ]; then echo "Already installed or occupied: $p" >&2; exit 1; fi
done
stage="$(mktemp -d /etc/.mudi-sb.XXXXXX)"
init_tmp=
cleanup() {
    [ -z "$init_tmp" ] || rm -f "$init_tmp"
    if [ -d "$stage" ]; then
        for f in SHA256SUMS config.json geosite-cn.srs policy.nft mode control service input.nft sing-box LICENSE install.sh; do
            rm -f "$stage/$f"
        done
        rmdir "$stage" 2>/dev/null || :
    fi
}
trap cleanup EXIT
for f in SHA256SUMS config.json geosite-cn.srs policy.nft mode control service input.nft sing-box LICENSE install.sh; do
    cp "$f" "$stage/$f"
done
chmod 700 "$stage/control" "$stage/service" "$stage/sing-box"
(cd "$stage" && sha256sum -cs SHA256SUMS)
init_tmp="$(mktemp /etc/init.d/.mudi-sb.XXXXXX)"
cp "$stage/service" "$init_tmp"
chmod 755 "$init_tmp"
mv "$stage" /etc/mudi-sb
stage=/etc/mudi-sb
mv "$init_tmp" /etc/init.d/mudi-sb
trap - EXIT
echo "Staged, disabled. Next: /etc/mudi-sb/control trial"
