"""Discord icin yerel proxy: sifreli DNS (DoH) + TLS ClientHello parcalama.

- Yalnizca 127.0.0.1 uzerinde dinler; harici kutuphane gerektirmez.
- TLS'i cozmez, sertifika kurmaz: trafik Discord'a kadar uctan uca sifreli kalir.
- Sistem ayarlarini degistirmez, yonetici yetkisi istemez.

Kullanim:
  python discord_proxy.py          proxy'yi baslat
  python discord_proxy.py --open   proxy'yi baslat ve Discord'u tarayicida ac
  python discord_proxy.py --test   baglantilari sina ve cik
"""
import argparse
import asyncio
import json
import os
import ssl
import subprocess
import sys
import time

HOST = "127.0.0.1"
DOMAINS = (
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
    "discord.media", "discordcdn.com", "discord.dev", "discord.new",
    "discord.gift", "discordstatus.com", "dis.gd", "discord.co",
    "discordsays.com", "discordactivities.com",
)
# (sunucu IP'si, sertifikada dogrulanan ad, yol)
DOH = (
    ("1.1.1.1", "cloudflare-dns.com", "/dns-query"),
    ("8.8.8.8", "dns.google", "/resolve"),
    ("1.0.0.1", "cloudflare-dns.com", "/dns-query"),
)
STRATEGIES = ("tls-kayit", "tcp-bolme", "tls-kayit+tcp", "kucuk-parca")
TIMEOUT = 8

dns_cache = {}
best = 0  # en son calisan strateji


def log(*args):
    print(time.strftime("%H:%M:%S"), *args, flush=True)


def is_discord(host):
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in DOMAINS)


async def close(writer):
    writer.close()
    try:
        await writer.wait_closed()
    except (OSError, ssl.SSLError):
        pass


# --- Sifreli DNS -----------------------------------------------------------

async def doh_query(server, name, path, host):
    reader, writer = await asyncio.open_connection(
        server, 443, ssl=ssl.create_default_context(), server_hostname=name)
    try:
        # HTTP/1.0: cevap "chunked" gelmez, baglanti kapaninca biter.
        writer.write((f"GET {path}?name={host}&type=A HTTP/1.0\r\nHost: {name}\r\n"
                      "Accept: application/dns-json\r\n\r\n").encode())
        await writer.drain()
        head, _, body = (await reader.read(-1)).partition(b"\r\n\r\n")
    finally:
        await close(writer)
    if b" 200" not in head.split(b"\r\n")[0]:
        raise OSError("DoH HTTP hatasi")
    answers = [a for a in json.loads(body).get("Answer", []) if a["type"] == 1]
    if not answers:
        raise OSError(f"{host} icin A kaydi yok")
    return [a["data"] for a in answers], min(a["TTL"] for a in answers)


async def resolve(host):
    cached = dns_cache.get(host)
    if cached and cached[1] > time.monotonic():
        return cached[0]
    error = None
    for server, name, path in DOH:
        try:
            ips, ttl = await asyncio.wait_for(doh_query(server, name, path, host), TIMEOUT)
            dns_cache[host] = (ips, time.monotonic() + max(ttl, 60))
            return ips
        except (OSError, ValueError, KeyError, asyncio.TimeoutError) as exc:
            error = exc
    raise OSError(f"DNS cozulemedi: {host} ({error})")


# --- ClientHello parcalama -------------------------------------------------

def fragment(record, host, strategy):
    """ClientHello'yu alan adinin ortasindan bol; TCP parcalarini dondur."""
    header, body = record[:3], record[5:]
    pos = body.find(host.encode())
    cut = pos + len(host) // 2 if pos >= 0 else len(body) // 2

    def rec(data):
        return header + len(data).to_bytes(2, "big") + data

    if strategy == "tls-kayit":
        return [rec(body[:cut]) + rec(body[cut:])]
    if strategy == "tcp-bolme":
        return [record[:1], record[1:cut + 5], record[cut + 5:]]
    if strategy == "tls-kayit+tcp":
        return [rec(body[:cut]), rec(body[cut:])]
    # kucuk-parca: alan adi cevresini 2 baytlik TLS kayitlarina ayir
    start, end = max(cut - 12, 1), min(cut + 12, len(body))
    return ([rec(body[:start])]
            + [rec(body[i:min(i + 2, end)]) for i in range(start, end, 2)]
            + ([rec(body[end:])] if end < len(body) else []))


async def try_connect(ip, port, pieces):
    reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), TIMEOUT)
    try:
        for i, piece in enumerate(pieces):
            if i:
                await asyncio.sleep(0.02)
            writer.write(piece)
            await writer.drain()
        first = await asyncio.wait_for(reader.read(65536), TIMEOUT)
        if not first or first[0] != 0x16:  # gercek bir ServerHello bekliyoruz
            raise ConnectionResetError("baglanti engellendi")
        return reader, writer, first
    except BaseException:
        await close(writer)
        raise


async def connect_discord(host, port, record):
    """Calisan yontemi bulana kadar sirayla dene, bulunca hatirla."""
    global best
    ips = await resolve(host)
    error = None
    for n in range(len(STRATEGIES)):
        index = (best + n) % len(STRATEGIES)
        name = STRATEGIES[index]
        try:
            result = await try_connect(ips[n % len(ips)], port, fragment(record, host, name))
            best = index
            return (*result, name)
        except (OSError, asyncio.TimeoutError) as exc:
            error = exc
            log(f"  {host}: {name} olmadi ({type(exc).__name__})")
    raise OSError(f"{host}: hicbir yontem calismadi ({error})")


# --- Proxy -----------------------------------------------------------------

async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except OSError:
        writer.close()


def pac(port):
    tests = " || ".join(f'dnsDomainIs(h, ".{d}") || h == "{d}"' for d in DOMAINS)
    return ("function FindProxyForURL(url, h) {\n"
            f'  if ({tests}) return "PROXY {HOST}:{port}";\n'
            '  return "DIRECT";\n}\n').encode()


async def handle(reader, writer):
    remote = None
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), TIMEOUT)
        method, target = head.split(b"\r\n")[0].decode("latin-1").split(" ")[:2]
        if method == "GET" and target == "/proxy.pac":
            body = pac(writer.get_extra_info("sockname")[1])
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n"
                         b"Connection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            await writer.drain()
            return
        if method != "CONNECT":
            writer.write(b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return

        host, _, port = target.rpartition(":")
        host, port = host.strip("[]").lower(), int(port)
        ok = b"HTTP/1.1 200 Connection Established\r\n\r\n"
        if is_discord(host):
            writer.write(ok)
            await writer.drain()
            header = await asyncio.wait_for(reader.readexactly(5), 30)
            if header[0] != 0x16:
                raise OSError(f"{host}: TLS disi trafik")
            record = header + await reader.readexactly(int.from_bytes(header[3:5], "big"))
            remote_reader, remote, first, name = await connect_discord(host, port, record)
            log(f"OK {host} [{name}]")
            writer.write(first)
            await writer.drain()
        else:  # diger siteler: dokunmadan aktar
            remote_reader, remote = await asyncio.wait_for(
                asyncio.open_connection(host, port), TIMEOUT)
            writer.write(ok)
            await writer.drain()
        await asyncio.gather(pipe(reader, remote), pipe(remote_reader, writer))
    except (OSError, ValueError, asyncio.TimeoutError,
            asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
        if str(exc) and not isinstance(exc, asyncio.IncompleteReadError):
            log("HATA", exc)
    finally:
        if remote:
            await close(remote)
        await close(writer)


# --- Test ve tarayici ------------------------------------------------------

async def probe(port, host, request):
    """Proxy uzerinden, sertifikayi dogrulayarak gercek bir istek yap."""
    reader, writer = await asyncio.open_connection(HOST, port)
    try:
        writer.write(f"CONNECT {host}:443 HTTP/1.1\r\n\r\n".encode())
        await writer.drain()
        await reader.readuntil(b"\r\n\r\n")
        await writer.start_tls(ssl.create_default_context(), server_hostname=host)
        writer.write(request.encode())
        await writer.drain()
        return (await reader.readline()).decode("latin-1").strip()
    finally:
        await close(writer)


async def run_tests(port):
    def get(host, path):
        return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n"
                "Connection: close\r\n\r\n")
    ws = ("GET /?v=10&encoding=json HTTP/1.1\r\nHost: gateway.discord.gg\r\n"
          "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
    cases = (
        ("API", "discord.com", get("discord.com", "/api/v10/gateway"), "200"),
        ("Giris sayfasi", "discord.com", get("discord.com", "/login"), "200"),
        ("Mesajlasma", "gateway.discord.gg", ws, "101"),
        ("Resimler", "cdn.discordapp.com", get("cdn.discordapp.com", "/embed/avatars/0.png"), "200"),
    )
    passed = True
    for label, host, request, want in cases:
        try:
            status = await asyncio.wait_for(probe(port, host, request), 45)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError) as exc:
            status = f"{type(exc).__name__}: {exc}"
        good = f" {want}" in status
        passed &= good
        print(f"[{'GECTI' if good else 'KALDI'}] {label:14} {host:22} {status}", flush=True)
    return passed


def open_browser(port):
    """Ayri profille Chrome/Edge ac; normal tarayici profiline dokunma."""
    roots = [os.environ.get(v) for v in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
    for sub in (r"Google\Chrome\Application\chrome.exe", r"Microsoft\Edge\Application\msedge.exe"):
        for root in filter(None, roots):
            exe = os.path.join(root, sub)
            if os.path.exists(exe):
                profile = os.path.join(os.path.expanduser("~"), ".discord-proxy-profil")
                subprocess.Popen([
                    exe, f"--user-data-dir={profile}",
                    f"--proxy-pac-url=http://{HOST}:{port}/proxy.pac",
                    "--no-first-run", "--app=https://discord.com/app"])
                return
    log("Chrome/Edge bulunamadi; tarayicida proxy'yi elle ayarla.")


async def main():
    parser = argparse.ArgumentParser(description="Discord icin yerel proxy")
    parser.add_argument("--port", type=int, default=8881)
    parser.add_argument("--open", action="store_true", help="Discord'u tarayicida ac")
    parser.add_argument("--test", action="store_true", help="baglantilari sina ve cik")
    args = parser.parse_args()

    server = await asyncio.start_server(handle, HOST, 0 if args.test else args.port)
    port = server.sockets[0].getsockname()[1]
    if args.test:
        return 0 if await run_tests(port) else 1
    log(f"Proxy hazir: {HOST}:{port}  (durdurmak icin Ctrl+C)")
    if args.open:
        open_browser(port)
    await server.serve_forever()


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        sys.exit(f"Baslatilamadi (port kullanimda olabilir, --port dene): {exc}")
