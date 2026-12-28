#!/usr/bin/env python3
"""UDP payloads of recorded connections from nDPI's captures, for replay.py.

replay-make.py <nDPI source folder> <output.json>
"""
import collections, json, os, socket, struct, subprocess, sys

# file, client port, what the detector should call it
WANT = [
    ("youtube_quic.pcap", 56074, "YouTube"), ("quic.pcap", 35236, "YouTube"),
    ("quic.pcap", 57833, "GMail"), ("quic_q46_b.pcap", 45530, "YouTubeUpload"),
    ("quic-mvfst-27.pcapng", 35957, "Facebook"), ("quic-27.pcap", 64229, "PlayStore"),
    ("quic_t51.pcap", 55356, "Google"), ("quic-mvfst-exp.pcap", 57587, "FbookReelStory"),
    ("sites2.pcapng", 55131, "HBO"), ("google_meet.pcapng", 59369, "GoogleMeet"),
]


def packets(path):
    raw = subprocess.run(["tcpdump", "-r", path, "-w", "-", "udp"], capture_output=True, check=True).stdout
    end = "<" if raw[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    link = struct.unpack_from(end + "I", raw, 20)[0]
    at = 24
    while at + 16 <= len(raw):
        size = struct.unpack_from(end + "I", raw, at + 8)[0]
        p = raw[at + 16:at + 16 + size]
        at += 16 + size
        if link == 1 and p[12:14] == b"\x81\x00":
            p = p[4:]
        p = p[{1: 14, 113: 16, 276: 20, 0: 4}.get(link, 0):]
        if p[:1] and p[0] >> 4 == 4 and p[9] == 17:
            u = p[(p[0] & 15) * 4:struct.unpack_from(">H", p, 2)[0]]
        elif p[:1] and p[0] >> 4 == 6 and p[6] == 17:
            u = p[40:40 + struct.unpack_from(">H", p, 4)[0]]
        else:
            continue
        sport, dport = struct.unpack_from(">HH", u)
        yield sport, dport, u[8:]


out = []
for name, port, app in WANT:
    talk, server = [], None
    for sport, dport, data in packets(os.path.join(sys.argv[1], "tests/cfgs/default/pcap", name)):
        if sport == port and server in (None, dport):
            server = dport
            talk.append([0, data.hex()])
        elif dport == port and sport == server:
            talk.append([1, data.hex()])
    if not talk or talk[0][0]:
        sys.exit(f"{name}: no connection from port {port}")
    out.append({"file": name, "app": app, "port": server, "talk": talk[:60]})
json.dump(out, open(sys.argv[2], "w"))
for c in out:
    print(c["file"], c["app"], c["port"], len(c["talk"]), "packets")
