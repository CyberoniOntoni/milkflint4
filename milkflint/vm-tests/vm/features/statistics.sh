# Pages: data-statistics traffic-flow
# What counts and records by itself, from the first start.
on() {
	uci -q batch <<-X
		set milkflint.datastats.apps='1'
		commit milkflint
	X
	[ ! -x /etc/init.d/milkflint-apps ] || /etc/init.d/milkflint-apps reload
}
check() {
	want "Data Usage counts" 'running nlbwmon && enabled nlbwmon'
	want "Live Traffic sees the connection of a device" "at_home curl -s -m 5 http://$WEB/cgi-bin/ip; conntrack=\$(cat /proc/net/nf_conntrack); echo \"\$conntrack\" | grep -q 'src=$HOME_IP'"
	is milkflint.datastats.apps 1
	want "applications are named" 'running milkflint-apps && nft list table inet milkflint_apps | grep -q "log group 77"'
	want "a connection is offloaded after its first packets" '[ "$(uci -q get firewall.@defaults[0].flow_offloading_after)" = 16 ]'
	want "the counter takes the names" 'grep -qa names.sock /proc/$(pidof nlbwmon)/cmdline && [ -S /var/run/milkflint-apps/names.sock ]'
}
