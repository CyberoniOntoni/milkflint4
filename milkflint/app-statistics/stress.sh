# Part of router.sh: many new connections, and a full database.

sysctl -qw net.netfilter.nf_conntrack_max=262144
ip r add 10.11.13.0/24 via 10.11.12.2; ip -n net r add blackhole 10.11.13.0/24	# nobody answers there

flood() { # $1 name
	fresh; ip netns exec home python3 $H/flood.py 20 >/run/flood.txt &
	F=$!; sleep 3; watch_offload & O=$!; visit 1 0; kill $O; wait $F
	echo "$1: $(cat /run/flood.txt), $(cat /proc/sys/net/netfilter/nf_conntrack_count) known to the kernel"
	python3 -c "import json;r=json.load(open('/run/result.json'));print('  other connections:', sum(r['want'].values()), 'failed:', r['bad'][:5])"
	ok "$1: other connections work and are accelerated" "grep -q '\"bad\": \[\]' /run/result.json && [ \$(sort -n /run/offload | tail -1) -gt 0 ]"
}

echo "== 6 a flood of new connections, without and with names"
nft delete table inet milkflint_apps; nft -f $WORK/before.nft
flood "as today"
nft -f $WORK/after.nft; nft -f $H/copy.nft; detect
flood "with names"
sleep 5	# until the last ones have a name
grep -E 'VmHWM' /proc/$APP/status /proc/$NLB/status
ok "both programs are there after it" "kill -0 $APP && kill -0 $NLB"
ok "the detector stays small" "[ \$(awk '/VmHWM/{print \$2}' /proc/$APP/status) -lt 65536 ]"
# copies that find no room are lost, and their connections counted by port
echo "copies lost: $(awk -v p=$APP '$2 == 12 && $3 == p {print $9}' /proc/net/netlink)"
ok "it read most of the flood" "[ \$(grep -c 'after' /run/names.log) -gt \$(( \$(cut -d' ' -f1 /run/flood.txt) / 2 )) ]"
echo "names: $(grep -c ' - after' /run/names.log) without, $(grep -vc ' - after' /run/names.log) with"
kill $APP; wait $APP; nft delete table inet milkflint_apps; nft -f $WORK/before.nft
flood "as today, again"
nft -f $WORK/after.nft; nft -f $H/copy.nft; detect
sleep 12; fresh; visit 1 0; judge "after the flood" 95

echo "== 7 a full database"
LIMIT=30; fresh; visit 2 0; judge "30 rows at most" any
ok "the database is full of applications but for its last fifth" "[ \$($WORK/bin/nlbw -c json -g fam,proto,ip,layer7 -p $H/protocols | grep -oE '\[(4|6),' | wc -l) -le 30 ]"

[ $FAIL = 0 ] && echo "ALL PASSED" || echo "SOMETHING FAILED"
