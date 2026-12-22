"""Discord Proxy'nin program penceresi (siyah komut ekrani yerine).

Proxy arka planda ayri bir is parcaciginda calisir; pencere kapaninca durur.
"""
import argparse
import asyncio
import ctypes
import queue
import sys
import threading
import tkinter as tk
from tkinter import messagebox, ttk

import discord_proxy as proxy

GRAY, GREEN, RED = "#6b7280", "#15803d", "#b91c1c"
NET_ERRORS = (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError)


class QueueWriter:
    """print() ciktilarini pencereye tasir."""

    def __init__(self, events):
        self.events = events

    def write(self, text):
        if text:
            self.events.put(("text", text))

    def flush(self):
        pass


def explain(error):
    if "ulasilamiyor" in error:
        return "Discord'un IP adresleri engelli olabilir. Bu durumda VPN gerekir."
    if "DNS" in error:
        return "Discord'un adresi bulunamadı. İnternet bağlantını kontrol et."
    return "\"Bağlantıyı test et\"e bas, çıkan sonucu kopyalayıp geliştiriciye gönder."


class Engine:
    """Proxy'yi kendi asyncio dongusunde calistirir, olaylari kuyruga yazar."""

    def __init__(self, port, events):
        self.port, self.events = port, events
        self.server = None
        self.last_error = ""
        proxy.log = self.on_log
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()

    def submit(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop)

    def on_log(self, *args):
        line = " ".join(map(str, args))
        if line.startswith("HATA"):
            self.last_error = line
        self.events.put(("text", line + "\n"))

    async def start(self):
        try:
            self.server = await asyncio.start_server(proxy.handle, proxy.HOST, self.port)
        except OSError:
            running = await proxy.already_running(self.port)
            self.events.put(("busy", running))
            return
        self.events.put(("started", None))
        await self.check()

    async def check(self):
        self.last_error = ""
        request = ("GET /api/v10/gateway HTTP/1.1\r\nHost: discord.com\r\n"
                   "User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n")
        try:
            status = await asyncio.wait_for(
                proxy.probe(self.port, "discord.com", request), 90)
            connected = " 200" in status
        except NET_ERRORS as exc:
            connected = False
            self.last_error = self.last_error or str(exc)
        self.events.put(("checked", connected))

    async def test(self):
        try:
            print(f"Discord Proxy testi - Python {sys.version.split()[0]}, {sys.platform}")
            await proxy.diagnose()
            passed = await proxy.run_tests(self.port)
        except NET_ERRORS as exc:
            print(f"Test yarida kaldi: {exc}")
            passed = False
        self.events.put(("tested", passed))

    async def stop(self):
        if self.server:
            self.server.close()
            self.server = None
        # Acik baglantilari da kapat; yoksa Discord bir sure bagli kalir.
        others = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
        for task in others:
            task.cancel()
        await asyncio.gather(*others, return_exceptions=True)
        self.events.put(("stopped", None))


class App:
    def __init__(self, port, auto_open):
        self.port, self.auto_open = port, auto_open
        self.running = self.testing = False
        self.events = queue.Queue()
        sys.stdout = QueueWriter(self.events)
        self.root = tk.Tk()
        self.build()
        self.engine = Engine(port, self.events)
        self.start()
        self.root.after(100, self.poll)

    def build(self):
        root = self.root
        root.title("Discord Proxy")
        frame = ttk.Frame(root, padding=16)
        frame.pack(fill="both", expand=True)

        self.status = tk.Label(frame, font=("Segoe UI", 16, "bold"), anchor="w")
        self.status.pack(fill="x")
        self.detail = ttk.Label(frame, font=("Segoe UI", 10), wraplength=440)
        self.detail.pack(fill="x", pady=(4, 14))

        row = ttk.Frame(frame)
        row.pack(fill="x")
        self.open_button = ttk.Button(row, text="Discord'u Aç", command=self.open)
        self.toggle_button = ttk.Button(row, text="Durdur", command=self.toggle)
        self.test_button = ttk.Button(row, text="Bağlantıyı test et", command=self.test)
        self.copy_button = ttk.Button(row, text="Sonucu kopyala", command=self.copy)
        for column, button in enumerate((self.open_button, self.toggle_button,
                                         self.test_button, self.copy_button)):
            row.columnconfigure(column, weight=1, uniform="button")
            button.grid(row=0, column=column, sticky="ew", padx=(0 if column == 0 else 6, 0))

        ttk.Label(frame, text="Ayrıntılar").pack(anchor="w", pady=(14, 4))
        box = ttk.Frame(frame)
        box.pack(fill="both", expand=True)
        self.output = tk.Text(box, width=72, height=12, font=("Consolas", 9),
                              state="disabled", wrap="word", relief="solid", borderwidth=1)
        scroll = ttk.Scrollbar(box, command=self.output.yview)
        self.output.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.output.pack(side="left", fill="both", expand=True)

        root.update_idletasks()
        root.minsize(root.winfo_reqwidth(), root.winfo_reqheight())
        self.detail.bind("<Configure>",
                         lambda e: self.detail.configure(wraplength=e.width))
        root.protocol("WM_DELETE_WINDOW", self.close)

    def show(self, status, color, detail):
        self.status.configure(text=status, fg=color)
        self.detail.configure(text=detail)

    def buttons(self):
        ready = "normal" if self.running else "disabled"
        self.open_button.configure(state=ready)
        self.toggle_button.configure(text="Durdur" if self.running else "Başlat",
                                     state="normal")
        self.test_button.configure(
            state="normal" if self.running and not self.testing else "disabled")
        self.copy_button.configure(state="disabled" if self.testing else "normal")

    # --- Dugmeler ---

    def start(self):
        self.show("Bağlanıyor…", GRAY, "Çalışan yöntem aranıyor. Bu biraz sürebilir.")
        self.buttons()
        self.toggle_button.configure(state="disabled")
        self.engine.submit(self.engine.start())

    def toggle(self):
        if not self.running:
            self.start()
            return
        self.running = self.testing = False
        self.buttons()
        self.toggle_button.configure(state="disabled")
        self.engine.submit(self.engine.stop())

    def open(self):
        if not proxy.open_browser(self.port):
            messagebox.showerror("Discord Proxy",
                                 "Chrome veya Edge açılamadı. İkisinden biri kurulu olmalı.")

    def test(self):
        self.testing = True
        self.buttons()
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")
        self.show("Test ediliyor…", GRAY, "Bu birkaç dakika sürebilir. Discord'u kullanabilirsin.")
        self.engine.submit(self.engine.test())

    def copy(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.output.get("1.0", "end").strip())
        self.copy_button.configure(text="Kopyalandı")
        self.root.after(1500, lambda: self.copy_button.configure(text="Sonucu kopyala"))

    def close(self):
        if self.running and not messagebox.askokcancel(
                "Discord Proxy", "Program kapanınca Discord'un bağlantısı kesilir. Kapatılsın mı?"):
            return
        self.root.destroy()

    # --- Proxy'den gelen olaylar ---

    def poll(self):
        try:
            while True:
                kind, value = self.events.get_nowait()
                if getattr(self, "on_" + kind)(value) == "exit":
                    return
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    def on_text(self, text):
        self.output.configure(state="normal")
        self.output.insert("end", text)
        if int(self.output.index("end-1c").split(".")[0]) > 500:
            self.output.delete("1.0", "100.0")
        self.output.configure(state="disabled")
        self.output.see("end")

    def on_started(self, _):
        self.running = True
        self.buttons()

    def on_checked(self, connected):
        if not self.running:
            return
        if connected:
            self.show("Bağlı", GREEN,
                      "Discord'u kullanırken bu pencereyi kapatma, küçültebilirsin.")
            if self.auto_open:
                self.auto_open = False
                self.open()
        else:
            self.show("Bağlanamadı", RED, explain(self.engine.last_error))

    def on_tested(self, passed):
        if not self.running:
            return
        self.testing = False
        self.buttons()
        if passed:
            self.show("Bağlı", GREEN, "Test başarılı: Discord'un tüm bölümlerine ulaşılıyor.")
        else:
            self.show("Sorun var", RED,
                      "Test geçmedi. \"Sonucu kopyala\"ya basıp geliştiriciye gönder.")

    def on_stopped(self, _):
        self.show("Durduruldu", GRAY, "Discord'a bağlanmak için Başlat'a bas.")
        self.buttons()

    def on_busy(self, already_running):
        if already_running:  # program zaten acik: yalnizca Discord'u goster
            if self.auto_open:
                self.open()
            self.root.destroy()
            return "exit"
        self.show("Başlatılamadı", RED,
                  f"{self.port} numaralı portu başka bir program kullanıyor.")
        self.buttons()


def main():
    parser = argparse.ArgumentParser(description="Discord Proxy penceresi")
    parser.add_argument("--port", type=int, default=8881)
    parser.add_argument("--no-open", action="store_true", help="tarayiciyi kendiliginden acma")
    args = parser.parse_args()
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # yazilar bulanik olmasin
    except (AttributeError, OSError):
        pass
    App(args.port, not args.no_open).root.mainloop()


if __name__ == "__main__":
    main()
