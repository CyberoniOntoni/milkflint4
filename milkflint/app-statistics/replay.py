"""The server and the client of the test: real TLS connections with known names
and sizes, and recorded UDP connections played again in both directions."""
import json, os, queue, socket, ssl, struct, sys, threading, time

HERE = os.environ["WORK"]
UDP = json.load(open(f"{HERE}/udp.json"))
# server name, what the detector should call it ("" for no application)
TLS = [("www.youtube.com", "YouTube"), ("discord.com", "Discord"), ("store.steampowered.com", "Steam"),
       ("www.netflix.com", "Netflix"), ("open.spotify.com", "Spotify"), ("www.twitch.tv", "Twitch"),
       ("www.example.org", "")]
SIZES = [300, 40_000, 1_500_000]
SERVERS = ["10.11.12.2", "2001:db8:ffff::2"]


def serve_tls():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{HERE}/cert.pem", f"{HERE}/key.pem")

    def one(s):
        try:
            s = ctx.wrap_socket(s, server_side=True)
            while True:
                n = int(s.recv(64) or 0)
                if not n:
                    return
                s.sendall(b"x" * n)
        except (OSError, ValueError):
            pass
        finally:
            s.close()

    l = socket.create_server(("::", 443), family=socket.AF_INET6, dualstack_ipv6=True, backlog=500)
    while True:
        threading.Thread(target=one, args=(l.accept()[0],), daemon=True).start()


def serve_udp(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.bind(("::", port))
    calls = {}
    while True:
        data, who = s.recvfrom(65535)
        if data.startswith(b"ping"):
            s.sendto(data, who)
            continue
        # a client's port can come back with another call
        talk = next((c["talk"] for c in UDP if bytes.fromhex(c["talk"][0][1]) == data), None) or calls.get(who, [])
        calls[who] = talk
        # what followed this packet, again if it was sent again
        at = next((i + 1 for i, p in enumerate(talk) if p == [0, data.hex()]), len(talk))
        while at < len(talk) and talk[at][0]:
            s.sendto(bytes.fromhex(talk[at][1]), who)
            at += 1


def play(host, c):
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.connect((host, c["port"]))
    last = b""
    for side, data in c["talk"]:
        if not side:
            last = bytes.fromhex(data)
            s.send(last)
            continue
        # like QUIC, send again what got no answer
        for attempt in range(5):
            try:
                s.recv(65535)
                break
            except TimeoutError:
                s.send(last)
        else:
            raise TimeoutError("no answer")


def fetch(host, name, size, reset=False, pause=0):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    raw = socket.create_connection((host, 443), 20)
    if size == SIZES[0] and name == TLS[0][0]:
        time.sleep(5)  # opened ahead of time, as browsers do
    s = ctx.wrap_socket(raw, server_hostname=name)
    for part in range(4 if pause else 1):
        s.sendall(b"%d" % size)
        got = 0
        while got < size:
            d = s.recv(65536)
            if not d:
                raise OSError("closed early")
            got += len(d)
        time.sleep(pause)
    if reset:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.close()


def client(rounds, pause):
    jobs, bad, want = queue.Queue(), [], {}
    for r in range(rounds):
        for host in SERVERS:
            for name, app in TLS:
                for size in SIZES:
                    jobs.put((fetch, (host, name, size, r % 2 == 1, pause)))
                    want[app] = want.get(app, 0) + 1
            for c in UDP:
                jobs.put((play, (host, c)))
                want[c["app"]] = want.get(c["app"], 0) + 1

    def work():
        while True:
            try:
                f, a = jobs.get_nowait()
            except queue.Empty:
                return
            try:
                f(*a)
            except OSError as e:
                bad.append(f"{f.__name__} {a[0]} {a[1] if f is fetch else a[1]['file']}: {e}")

    crew = [threading.Thread(target=work) for _ in range(30 if pause else 8)]
    [t.start() for t in crew]
    [t.join() for t in crew]
    json.dump({"want": want, "bad": bad}, open(sys.argv[2], "w"))


if sys.argv[1] == "server":
    for p in {c["port"] for c in UDP} | {3074}:
        threading.Thread(target=serve_udp, args=(p,), daemon=True).start()
    serve_tls()
else:
    client(int(sys.argv[3]), float(sys.argv[4]))
