// rpcd plugin for the "data-statistics" feature: nlbwmon's traffic
// accounting per device, its accounting periods, and optional 24 h samples
// in /tmp (milkflint.datastats.history). milkflint-apps names applications for
// nlbwmon while milkflint.datastats.apps is 1.
'use strict';

import { popen, access, readfile } from 'fs';
import { cursor } from 'uci';

const HISTORY_STATE = '/tmp/milkflint/usage-history.json';

function nlbw(args) {
	const fd = popen(`nlbw ${args} 2>/dev/null`, 'r');
	if (!fd)
		return null;
	const out = fd.read('all');
	fd.close();
	return out;
}

function read_history() {
	try {
		return json(readfile(HISTORY_STATE) ?? 'null');
	}
	catch (e) {
		return null;
	}
}

// Rows by application of one device, from the rows by device and application.
function of_device(table, mac) {
	const cols = table?.columns ?? [];
	const at = {};
	for (let c in [ 'mac', 'layer7', 'conns', 'rx_bytes', 'tx_bytes' ])
		at[c] = index(cols, c);
	const sums = {};
	for (let row in table?.data ?? []) {
		if (lc(row[at.mac] ?? '') != mac)
			continue;
		const name = row[at.layer7] ?? 'other';
		const s = (sums[name] ??= [ name, 0, 0, 0 ]);
		s[1] += row[at.conns];
		s[2] += row[at.rx_bytes];
		s[3] += row[at.tx_bytes];
	}
	return { columns: [ 'layer7', 'conns', 'rx_bytes', 'tx_bytes' ], data: values(sums) };
}

return {
	'milkflint.traffic': {
		// accounting periods with data, newest first (YYYY-MM-DD start dates);
		// none while it's off (milkflint.datastats.enabled: nlbwmon is stopped)
		periods: {
			call: function() {
				const uci = cursor();
				const enabled = uci.get('milkflint', 'datastats', 'enabled') != '0';
				// the program that names applications: in the firmware, and turned on
				const apps = {
					installed: access('/usr/sbin/milkflint-apps', 'x') == true,
					enabled: uci.get('milkflint', 'datastats', 'apps') == '1'
				};
				if (!access('/usr/sbin/nlbw', 'x'))
					return { installed: false, enabled, apps, periods: [] };
				const out = nlbw('-c list') ?? '';
				return { installed: true, enabled, apps, periods: sort(filter(split(trim(out), '\n'), (l) => match(l, /^\d{4}-\d{2}-\d{2}$/s)), (a, b) => (a > b) ? -1 : ((a < b) ? 1 : 0)) };
			}
		},
		// traffic per device (mac) or per application (layer7) in a period; mac: of this device only
		usage: {
			args: { period: '', group: 'mac', mac: '' },
			call: function(req) {
				const one = lc(req.args.mac ?? '');
				if (one != '' && !match(one, /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/s))
					return { columns: [], data: [] };
				const by_app = req.args.group == 'layer7';
				const group = by_app ? (one != '' ? 'mac,layer7' : 'layer7') : 'mac,ip';
				let args = `-c json -g ${group} -o -rx_bytes`;
				if (match(req.args.period ?? '', /^\d{4}-\d{2}-\d{2}$/s))
					args += ` -t ${req.args.period}`;
				let parsed = null;
				try {
					parsed = json(nlbw(args) ?? 'null');
				}
				catch (e) {
					parsed = null;
				}
				if (by_app && one != '')
					return of_device(parsed, one);
				return parsed ?? { columns: [], data: [] };
			}
		},
		// last-24h samples (absolute nlbwmon counters per MAC); empty while off
		history: {
			args: { hours: 24 },
			call: function(req) {
				const on = cursor().get('milkflint', 'datastats', 'history') == '1';
				const hours = int(req.args.hours ?? 24);
				const span = (hours == 1 || hours == 4 || hours == 8 || hours == 24) ? hours * 3600 : 24 * 3600;
				const now = time();
				const state = on ? read_history() : null;
				const since = now - span;
				const samples = filter(state?.samples ?? [], (s) => (s?.t ?? 0) >= since);
				return {
					enabled: on,
					now,
					interval: state?.interval ?? 300,
					since,
					samples
				};
			}
		}
	}
};
