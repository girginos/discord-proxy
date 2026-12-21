# Discord Proxy

Discord'un DNS ve SNI filtrelemesiyle engellendiği ağlarda, Discord'u tarayıcıda açan küçük bir yerel proxy. Tek dosya Python, harici kütüphane yok.

## Kullanım

Gerekenler: Windows, Python 3.11+ ve Chrome veya Edge.

`Discord-Ac.bat` dosyasına çift tıkla. Discord ayrı bir pencerede açılır. Siyah pencere açık kalmalı.

Komut satırından:

```
python discord_proxy.py          # yalnızca proxy (127.0.0.1:8881)
python discord_proxy.py --open   # proxy + tarayıcıda Discord
python discord_proxy.py --test   # bağlantıları sına ve çık
```

## Nasıl çalışır?

1. Discord adreslerini şifreli DNS (DoH) ile çözer.
2. TLS ClientHello mesajını alan adının ortasından böler; böylece filtre adı tanıyamaz.
3. Bir bölme yöntemi çalışmazsa sıradakini dener.

## Güvenlik

- TLS'i çözmez, sertifika kurmaz; trafik Discord'a kadar şifreli kalır.
- Yalnızca `127.0.0.1` üzerinde dinler.
- Sistem ayarlarını değiştirmez, yönetici izni istemez.
- Tarayıcı için ayrı bir profil kullanır: `%USERPROFILE%\.discord-proxy-profil`

## Sınırlar

- VPN değildir, IP adresini gizlemez.
- Ses ve görüntü trafiği (UDP) proxy'den geçmez.
- Discord masaüstü uygulamasıyla denenmedi.
