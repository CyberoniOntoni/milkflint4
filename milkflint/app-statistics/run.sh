#!/bin/bash
# Tests app statistics in a virtual router: the patched firewall4 writes the
# rules, the patched nlbwmon counts and milkflint-apps names. It needs no
# Flint 4 and shows nothing about its network chip or its Wi-Fi.
#
# run.sh <folder> [core|stress]. The folder holds:
#   bzImage          x86-64 kernel with this repository's generic patches
#   bin/             nlbwmon, nlbw and milkflint-apps for this computer
#   firewall4/       its source with our patches; ucode/ a built ucode
#   nDPI/            its source, for the recorded connections
set -e
W=$(readlink -f "$1"); H=$(dirname "$(readlink -f "$0")"); PART=${2:-core}
rm -rf "$W/tests" "$W/ird"; mkdir -p "$W/tests" "$W"/ird/{bin,n,proc,dev}
cp "$H"/*.{py,sh} "$H/../../package/milkflint/milkflint-apps/files/copy.nft" "$W/tests/"
cp -r "$H/stub" "$H/page-call.uc" "$W/tests/"
# the page's plugin calls the installed programs
sed "s#\`nlbw #\`$W/bin/nlbw -p $W/tests/protocols #; s#/usr/sbin/#$W/bin/#g" \
	"$H/../../package/milkflint/milkflint-ui/files/features/data-statistics/rpcd.uc" >"$W/tests/rpcd.uc"
grep -v '^#' "$W/protocols.txt" >"$W/tests/protocols"
cp "$H/../../package/milkflint/milkflint-apps/files/apps" "$W/tests/protocols.apps"
python3 -I "$H/replay-make.py" "$W/nDPI" "$W/udp.json" >/dev/null
[ -f "$W/key.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/key.pem" \
	-out "$W/cert.pem" -days 3650 -subj /CN=test 2>/dev/null

for kind in before after; do
	d=$(mktemp -d); mkdir "$d/uci"
	n=0; copy=; [ $kind = after ] && n=16 && copy=", \"include\": [ { \"type\": \"nftables\", \"position\": \"ruleset-append\", \"path\": \"$W/tests/copy.nft\" } ]"
	cat >"$d/uci/firewall.json" <<-J
	{ "defaults": [ { "input": "ACCEPT", "output": "ACCEPT", "forward": "REJECT", "flow_offloading": "1", "flow_offloading_after": "$n" } ],
	  "zone": [ { "name": "lan", "network": "lan", "input": "ACCEPT", "output": "ACCEPT", "forward": "ACCEPT", "auto_helper": 0 },
	            { "name": "wan", "network": "wan", "input": "ACCEPT", "output": "ACCEPT", "forward": "REJECT", "masq": "1", "mtu_fix": "1", "auto_helper": 0 } ],
	  "forwarding": [ { "src": "lan", "dest": "wan" } ]$copy }
	J
	echo '{}' >"$d/uci/helpers.json"
	mkdir "$d/fs"; echo there >"$d/fs/open~$(echo "$W/tests/copy.nft" | tr -c 'A-Za-z0-9_\n-' _).txt"
	(cd "$W/firewall4" && "$W/ucode/ucode" -S -T, -L "$W/ucode" -L./tests/lib -L./root/usr/share/ucode \
		-D MOCK_SEARCH_PATH='["'"$d"'", "./tests/mocks"]' -l mocklib -l fw4 - <"$H/rules.uc") >"$W/$kind.nft"
	rm -r "$d"
done
diff "$W/before.nft" "$W/after.nft" || true

cp "$H/init" "$W/ird/init"; chmod +x "$W/ird/init"; cp "$(command -v busybox)" "$W/ird/bin/"
(cd "$W/ird" && find . | cpio -o -H newc 2>/dev/null | gzip) >"$W/ird.gz"
timeout "${LIMIT:-560}" qemu-system-x86_64 -accel tcg,thread=multi -cpu max -smp 4 -m 3G -nographic -no-reboot -net none \
	-kernel "$W/bzImage" -initrd "$W/ird.gz" -append "console=ttyS0 quiet panic=-1 WORK=$W PART=$PART" \
	-fsdev local,id=r,path=/,security_model=none,readonly=on,multidevs=remap \
	-device virtio-9p-pci,fsdev=r,mount_tag=rootfs </dev/null | grep --line-buffered -avE 'SeaBIOS|iPXE|Booting|^\s*$' | tee "$W/result-$PART.txt"
grep -q 'ALL PASSED' "$W/result-$PART.txt"
