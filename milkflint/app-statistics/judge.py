"""Compares nlbwmon's table with what the client did and with the wire."""
import collections, json, sys

usage, result, wire, share, title = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), int(sys.argv[3]), sys.argv[4], sys.argv[5]
col = {n: i for i, n in enumerate(usage["columns"])}
conns, size = collections.Counter(), 0
PORTS = {"HTTPS", "QUIC", "other", "HTTP", "DNS"}
macs = set()
for r in usage["data"]:
    name = r[col["layer7"]] or "other"
    conns["" if name in PORTS else name] += r[col["conns"]]
    size += r[col["rx_bytes"]] + r[col["tx_bytes"]]
    macs.add(r[col["mac"]])
want = collections.Counter(result["want"])
named = sum(want.values()) - want[""]
right = sum(min(conns[a], n) for a, n in want.items() if a)
wrong = {a: (conns[a], want[a]) for a in set(conns) | set(want) if conns[a] != want[a]}
good = True
if result["bad"]:
    good = False
    print("  failed connections:", len(result["bad"]), result["bad"][:3])
if abs(size - wire) > wire * 0.01:
    good = False
if share == "none" and sum(n for a, n in conns.items() if a):
    good = False
if share.isdigit() and right * 100 < int(share) * named:
    good = False
print("PASS" if good else "FAIL", f"{title}: {sum(want.values())} connections, {len(result['bad'])} failed;",
      f"named {right} of {named}; counted {size} of {wire} bytes ({100 * size / wire:.2f}%); devices {len(macs)}")
if wrong:
    print("  counted, expected:", dict(list(wrong.items())[:14]))
sys.exit(not good)
