#!/bin/bash
# The virtual router: runs inside the VM, see run.sh. The LAN is a bridge, the
# internet port is called pppoe-wan as in firewall4's own tests, and firewall4
# wrote the rules.
set -u
export PATH=/usr/sbin:/usr/bin:/sbin:/bin WORK=$1
PART=$2
H=$WORK/tests
mount -t tmpfs t /var/tmp
FAIL=0
ok() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; FAIL=1; fi; }

ip link set lo up
for n in home net; do ip netns add $n; done
ip link add eth1 type veth peer name eth0 netns home
ip link add pppoe-wan type veth peer name eth0 netns net
ip link add eth0 type dummy
ip link add br-lan type bridge
ip link set eth1 master br-lan
for d in eth0 eth1 br-lan pppoe-wan; do ip link set $d up; done
for n in home net; do ip -n $n link set lo up; ip -n $n link set eth0 up; done
ip a add 192.168.26.1/24 dev br-lan; ip a add 2001:db8:1000:1::1/64 dev br-lan nodad
ip a add 10.11.12.1/24 dev pppoe-wan; ip a add 2001:db8:ffff::1/64 dev pppoe-wan nodad
ip -n home a add 192.168.26.2/24 dev eth0; ip -n home a add 2001:db8:1000:1::2/64 dev eth0 nodad
ip -n net a add 10.11.12.2/24 dev eth0; ip -n net a add 2001:db8:ffff::2/64 dev eth0 nodad
ip -n home r add default via 192.168.26.1; ip -n home -6 r add default via 2001:db8:1000:1::1
ip -n net r add default via 10.11.12.1; ip -n net -6 r add default via 2001:db8:ffff::1
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.netfilter.nf_conntrack_acct=1 \
	net.netfilter.nf_conntrack_tcp_timeout_time_wait=6 net.netfilter.nf_conntrack_tcp_timeout_last_ack=6 \
	net.netfilter.nf_conntrack_tcp_timeout_close=5 net.netfilter.nf_conntrack_udp_timeout=8 \
	net.netfilter.nf_conntrack_udp_timeout_stream=8 net.core.rmem_max=4194304
(ip netns exec net python3 $H/replay.py server) &
sleep 3

S=/run/milkflint-apps
mkdir -p $S /run/db /run/tmp; chgrp nogroup $S; chmod 2750 $S

NAMES="-A $S/names.sock"
count() {
	$WORK/bin/nlbwmon $NAMES -o /run/db -p $H/protocols -r 2s -i 1h -I ${DAY:-1} -G 10 -L ${LIMIT:-50000} \
		-s 192.168.26.0/24 -s 2001:db8:1000:1::/64 & NLB=$!
}
detect() { $WORK/bin/milkflint-apps -d $S -u nobody -v >>/run/names.log & APP=$!; }
wire() { local s=/sys/class/net/pppoe-wan/statistics; echo $(( $(<$s/rx_bytes) + $(<$s/tx_bytes) - 14 * ($(<$s/rx_packets) + $(<$s/tx_packets)) )); }
watch_offload() { : >/run/offload; while sleep 0.2; do grep -c OFFLOAD /proc/net/nf_conntrack >>/run/offload; done; }
visit() { ip netns exec home python3 $H/replay.py client /run/result.json $1 $2; }
fresh() { # a new count: no connections and an empty database
	[ -n "${NLB:-}" ] && kill $NLB 2>/dev/null && wait $NLB 2>/dev/null
	rm -rf /run/db/* /tmp-none; rm -f $S/names.sock.state; conntrack -F 2>/dev/null; count; sleep 1; W0=$(wire); }
judge() { # $1 name, $2 expected share of names, $3 mode
	sleep 14	# until the connections have ended for the kernel too
	timeout 20 $WORK/bin/nlbw -c json -g mac,layer7 -p $H/protocols >/run/usage.json || { FAIL=1; echo 'FAIL nlbw did not answer'; cat /proc/$NLB/{wchan,stat}; tail -3 /run/names.log; }
	python3 $H/judge.py /run/usage.json /run/result.json $(( $(wire) - W0 )) "$2" "$1" || FAIL=1
}

echo "== rules of firewall4"
nft -f $WORK/after.nft; ok "the rules load" "[ $? = 0 ]"
nft flush ruleset; nft -f $WORK/after.nft
ok "a firewall that is stopped and started has the copies again" "nft list table inet milkflint_apps | grep -q 'log group 77'"
nft list chain inet fw4 forward | grep "flow add"

if [ $PART = stress ]; then . $H/stress.sh; exit; fi

echo "== 1 named and counted"
fresh; detect; sleep 1
ok "the detector has no root, network or files" "[ \$(awk '/^Uid/{print \$2}' /proc/$APP/status) != 0 ] && grep -q '^CapEff:.*0000000000000000' /proc/$APP/status && nsenter -t $APP -n ip -o link | grep -q LOOPBACK && ! nsenter -t $APP -n ip -o link | grep -qE '[<,]UP[,>]|veth|pppoe|eth' && [ \$(readlink /proc/$APP/ns/net) != \$(readlink /proc/self/ns/net) ] && [ \$(readlink /proc/$APP/root) = $S ]"
watch_offload & visit 2 0; kill $!
ok "connections are accelerated after their first packets" "[ \$(sort -n /run/offload | tail -1) -gt 0 ]"
judge "all kinds, half of the TLS ones reset" 95
grep VmRSS /proc/$APP/status
ok "the detector can use few system calls" "grep -q '^Seccomp:.*2' /proc/$APP/status"
PAGE=$($WORK/ucode/ucode -L $WORK/ucode -L $H/stub $H/page-call.uc $H/rpcd.uc $(ip netns exec home cat /sys/class/net/eth0/address)); echo "$PAGE"
ok "the page gets the names of one device" "echo '$PAGE' | grep -q '\"youtube\": \[ \[ \"YouTube\"' && echo '$PAGE' | grep -q '\"same\": true, \"none\": 0, \"bad\": 0'"

echo "== 2 the counter restarts while 62 connections are open"
fresh; (sleep 6; kill $NLB) & visit 1 4 & V=$!; sleep 6.5; count; wait $V
judge "restart" 95

echo "== 3 the detector ends or hangs"
fresh; (sleep 1; kill -STOP $APP) & visit 2 0; judge "detector hangs" any
kill -CONT $APP; kill -9 $APP
fresh; visit 2 0; judge "no detector" none

echo "== 4 a new month, and a gap of months"
detect; fresh; visit 1 0; sleep 14
before=$($WORK/bin/nlbw -c json -g mac -p $H/protocols)
during=$($WORK/bin/nlbw -c json -g mac,layer7 -p $H/protocols)
date -s "$(date -d 'next month' +%Y-%m-02)" >/dev/null; sleep 5
old=$(date -d 'last month' +%Y-%m-01)
$WORK/bin/nlbw -c json -g mac,layer7 -p $H/protocols -t $old >/run/old.json
$WORK/bin/nlbw -c json -g mac -p $H/protocols -t $old >/run/oldmac.json
$WORK/bin/nlbw -c json -g ip -p $H/protocols -t $old >/run/oldip.json
APPS='YouTube|Steam|Discord'
ok "it had applications while it was the current one" "echo \"\$during\" | grep -qE \"\$APPS\""
ok "the old month has none, but has its traffic" "! grep -qE \"\$APPS\" /run/old.json && grep -q 192.168.26.2 /run/oldip.json"
ok "its totals are the same" "[ \"\$before\" = \"\$(cat /run/oldmac.json)\" ]"

visit 1 0; sleep 8
kill $NLB; wait $NLB 2>/dev/null	# off for two months, with applications in the file it leaves
last=$(date +%Y-%m-01); date -s "$(date -d '3 months' +%Y-%m-02)" >/dev/null; count; sleep 3
$WORK/bin/nlbw -c json -g mac,layer7 -p $H/protocols -t $last >/run/gap.json
ok "a month before a gap has none either" "grep -qE 'HTTPS|other' /run/gap.json && ! grep -qE \"\$APPS\" /run/gap.json"

echo "== 5 names not wanted any more, and another day to start again on"
usage() { $WORK/bin/nlbw -c json -g $1 -p $H/protocols ${2:+-t $2}; }
fresh; visit 1 0; sleep 14; before=$(usage mac); during=$(usage mac,layer7)
kill $NLB; wait $NLB 2>/dev/null; NAMES=; count; sleep 1
ok "switched off: no names of this period, the same totals" "echo '$during' | grep -qE '$APPS' && ! usage mac,layer7 | grep -qE '$APPS' && [ '$before' = \"\$(usage mac)\" ]"
NAMES="-A $S/names.sock"; fresh; visit 1 0; sleep 8; kill $NLB; wait $NLB 2>/dev/null
first=$(date +%Y%m01); had=$(python3 $H/dbapps.py /run/db/$first.db*); DAY=20; count; sleep 2
ok "another start day: no names in the period before" "[ $had -gt 0 ] && [ \$(python3 $H/dbapps.py /run/db/$first.db*) = 0 ]"
unset DAY

echo "== 6 switched off"
kill $APP; nft delete table inet milkflint_apps; nft -f $WORK/before.nft
fresh; watch_offload & visit 1 0; kill $!; ok "connections are accelerated" "[ \$(sort -n /run/offload | tail -1) -gt 0 ]"
judge "as today" none

[ $FAIL = 0 ] && echo "ALL PASSED" || echo "SOMETHING FAILED"
