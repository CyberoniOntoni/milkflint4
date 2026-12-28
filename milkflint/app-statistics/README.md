# App statistics: the core and its test

Off by default. **Name applications** on the page Data Usage turns it on
(`milkflint.datastats.apps`).

1. firewall4 offloads a connection after 16 packets (`flow_offloading_after`).
2. The table `milkflint_apps` copies those packets to a netlink log group. The
   packets do not wait.
3. `milkflint-apps` (nDPI) names the connection and tells nlbwmon.
4. nlbwmon counts the connection in a row of protocol 255 with the number of the
   application. Names of applications stay for the current period only: when it
   ends, their traffic goes to the row "other" of the device.

Without a name, or without the program, a connection is counted by its port.

`run.sh` (`core`, or `stress` for a flood of new connections and a full
database) tests this in a virtual router with real TLS connections and recorded
QUIC ones, over IPv4 and IPv6. Its header lists what the folder needs. It uses
software flow offloading, so it says nothing about the Flint 4's network chip,
its Wi-Fi or its latency.

nDPI's readers of TLS, QUIC, DNS and DHCP are free for not-for-profit use only.
