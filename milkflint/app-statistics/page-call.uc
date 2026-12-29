// Calls the Data Usage page's plugin as rpcd does, with nlbw of this test and
// a config with app statistics on. Prints the applications of one device.
'use strict';
const plugin = loadfile(ARGV[0])()['milkflint.traffic'];
const p = plugin.periods.call();
const all = plugin.usage.call({ args: { group: 'layer7' } });
const one = plugin.usage.call({ args: { group: 'layer7', mac: uc(ARGV[1]) } });
const none = plugin.usage.call({ args: { group: 'layer7', mac: '02:00:00:00:00:99' } });
const bad = plugin.usage.call({ args: { group: 'layer7', mac: "x'; id" } });
const sum = (t) => {
	let n = 0;
	for (let row in t.data)
		n += row[index(t.columns, 'rx_bytes')] + row[index(t.columns, 'tx_bytes')];
	return n;
};
print(sprintf('%J\n', {
	apps: p.apps, names: length(one.data), youtube: filter(one.data, (r) => r[0] == 'YouTube'),
	same: sum(all) == sum(one) && sum(all) > 0, none: length(none.data), bad: length(bad.data)
}));
