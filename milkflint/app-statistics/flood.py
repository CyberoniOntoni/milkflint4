"""New connections as fast as this computer makes them: recorded first packets
from new ports, some of them damaged."""
import json, os, random, socket, sys, time

UDP = [(c["port"], bytes.fromhex(next(p[1] for p in c["talk"] if not p[0]))) for c in json.load(open(os.environ["WORK"] + "/udp.json"))]
random.seed(1)
end, n, start = time.time() + float(sys.argv[1]), 0, time.time()
while time.time() < end:
    port, data = UDP[n % len(UDP)]
    if n % 4 == 0:
        data = bytearray(data)
        for _ in range(8):
            data[random.randrange(len(data))] = random.randrange(256)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(data, ("10.11.13.1", port))
    except OSError:
        pass
    s.close()
    n += 1
print(n, "connections,", round(n / (time.time() - start)), "each second")
