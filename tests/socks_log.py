"""Tiny SOCKS5 proxy that logs every destination (host or IP) and tunnels the traffic.
Used to prove the tool only talks to the sites being checked: run the tool with
--proxy socks5h://127.0.0.1:PORT and read the log.  Usage: python tests/socks_log.py PORT LOGFILE"""
import asyncio, socket, struct, sys

PORT, LOG = int(sys.argv[1]), sys.argv[2]

async def pipe(r, w):
    try:
        while (d := await r.read(65536)):
            w.write(d); await w.drain()
    except Exception:
        pass
    finally:
        try: w.close()
        except Exception: pass

async def handle(r, w):
    try:
        v, n = struct.unpack("BB", await r.readexactly(2)); await r.readexactly(n)
        w.write(b"\x05\x00")
        v, cmd, _, atyp = struct.unpack("BBBB", await r.readexactly(4))
        if atyp == 1: host = socket.inet_ntoa(await r.readexactly(4)); kind = "ip"
        elif atyp == 3: host = (await r.readexactly((await r.readexactly(1))[0])).decode(); kind = "name"
        else: host = socket.inet_ntop(socket.AF_INET6, await r.readexactly(16)); kind = "ip6"
        port = struct.unpack("!H", await r.readexactly(2))[0]
        open(LOG, "a").write(f"{kind} {host} {port}\n")
        rr, ww = await asyncio.open_connection(host, port)
        w.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await asyncio.gather(pipe(r, ww), pipe(rr, w))
    except Exception:
        try: w.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
        except Exception: pass
        w.close()

async def main():
    s = await asyncio.start_server(handle, "127.0.0.1", PORT)
    async with s: await s.serve_forever()
asyncio.run(main())
