# Discord Proxy

Discord'un DNS ve SNI filtrelemesiyle engellendiği ağlarda, Discord'u tarayıcıda açan küçük bir yerel proxy. Tek dosya Python, harici kütüphane yok.

## Kullanım

### Kurulumsuz (.exe)

[Releases](https://github.com/girginos/discord-proxy/releases) sayfasından `discord-proxy.exe` dosyasını indir ve çift tıkla. Python gerekmez; Chrome veya Edge yeterlidir. Discord ayrı bir pencerede açılır. Siyah pencere açık kalmalı.

Dosya imzasız olduğu için Windows SmartScreen uyarı gösterebilir. İstersen aşağıdaki gibi kaynaktan çalıştırabilir veya `.exe`'yi kendin derleyebilirsin.

### Kaynaktan

Gerekenler: Windows, Python 3.11+ ve Chrome veya Edge. `Discord-Ac.bat` dosyasına çift tıkla.

Komut satırından:

```
python discord_proxy.py          # yalnızca proxy (127.0.0.1:8881)
python discord_proxy.py --open   # proxy + tarayıcıda Discord
python discord_proxy.py --test   # bağlantıları sına ve çık
```

### .exe derleme

```
pip install pyinstaller
pyinstaller --onefile --console --noupx --name discord-proxy --version-file surum.txt discord_proxy.py
```

## Sorun bildirme

`discord-proxy.exe --test` (veya `python discord_proxy.py --test`) çıktısını ve internet sağlayıcının adını paylaş.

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
- Yalnızca TLS 1.2 kullanan eski programlar bazı yöntemlerle bağlanamayabilir; Chrome ve Edge etkilenmez.
