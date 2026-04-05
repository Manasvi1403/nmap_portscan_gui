import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import socket
import threading
import time

# ── Service labels for well-known ports ──────────────────────────────────────
SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 3306: "MySQL", 3389: "RDP",
    5900: "VNC", 8080: "HTTP-Alt",
}

MAX_THREADS = 500  # maximum concurrent threads


class PortScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Port Scanner")
        self.root.resizable(False, False)

        self.scanning = False
        self.open_ports = []
        self.start_time = None

        self._build_ui()

    # ── Build the GUI ─────────────────────────────────────────────────────────
    def _build_ui(self):
        pad = {"padx": 10, "pady": 6}

        # ── Input frame ───────────────────────────────────────────────────────
        input_frame = tk.LabelFrame(self.root, text="Scan Settings", padx=10, pady=8)
        input_frame.grid(row=0, column=0, columnspan=3, sticky="ew", **pad)

        tk.Label(input_frame, text="Target Host:").grid(row=0, column=0, sticky="w")
        self.host_var = tk.StringVar(value="scanme.nmap.org")
        tk.Entry(input_frame, textvariable=self.host_var, width=30).grid(row=0, column=1, padx=8)

        tk.Label(input_frame, text="Start Port:").grid(row=1, column=0, sticky="w", pady=4)
        self.start_var = tk.StringVar(value="1")
        tk.Entry(input_frame, textvariable=self.start_var, width=10).grid(row=1, column=1, sticky="w", padx=8)

        tk.Label(input_frame, text="End Port:").grid(row=2, column=0, sticky="w")
        self.end_var = tk.StringVar(value="1024")
        tk.Entry(input_frame, textvariable=self.end_var, width=10).grid(row=2, column=1, sticky="w", padx=8)

        # ── Buttons ───────────────────────────────────────────────────────────
        btn_frame = tk.Frame(self.root)
        btn_frame.grid(row=1, column=0, columnspan=3, pady=4)

        self.start_btn = tk.Button(btn_frame, text="▶  Start Scan", width=14,
                                   bg="#2196F3", fg="white", command=self.start_scan)
        self.start_btn.grid(row=0, column=0, padx=6)

        self.stop_btn = tk.Button(btn_frame, text="■  Stop", width=10,
                                  bg="#f44336", fg="white", state="disabled",
                                  command=self.stop_scan)
        self.stop_btn.grid(row=0, column=1, padx=6)

        self.save_btn = tk.Button(btn_frame, text="💾  Save Results", width=14,
                                  bg="#4CAF50", fg="white", state="disabled",
                                  command=self.save_results)
        self.save_btn.grid(row=0, column=2, padx=6)

        # ── Progress bar ──────────────────────────────────────────────────────
        prog_frame = tk.Frame(self.root)
        prog_frame.grid(row=2, column=0, columnspan=3, sticky="ew", padx=10)

        self.progress = ttk.Progressbar(prog_frame, length=460, mode="determinate")
        self.progress.pack(side="left", fill="x", expand=True)

        self.time_label = tk.Label(prog_frame, text="0.0s", width=6)
        self.time_label.pack(side="right")

        # ── Status label ──────────────────────────────────────────────────────
        self.status_var = tk.StringVar(value="Ready.")
        tk.Label(self.root, textvariable=self.status_var, anchor="w",
                 fg="#555").grid(row=3, column=0, columnspan=3, sticky="w", padx=12)

        # ── Results pane ──────────────────────────────────────────────────────
        result_frame = tk.LabelFrame(self.root, text="Results", padx=6, pady=6)
        result_frame.grid(row=4, column=0, columnspan=3, sticky="nsew", **pad)

        self.result_box = scrolledtext.ScrolledText(result_frame, width=60, height=18,
                                                    state="disabled", font=("Courier", 10))
        self.result_box.pack(fill="both", expand=True)

    # ── Input validation ──────────────────────────────────────────────────────
    def _validate(self):
        host = self.host_var.get().strip()
        if not host:
            messagebox.showerror("Error", "Please enter a target host.")
            return None, None, None
        try:
            start = int(self.start_var.get())
            end = int(self.end_var.get())
        except ValueError:
            messagebox.showerror("Error", "Ports must be integers.")
            return None, None, None
        if not (1 <= start <= 65535 and 1 <= end <= 65535):
            messagebox.showerror("Error", "Ports must be between 1 and 65535.")
            return None, None, None
        if start > end:
            messagebox.showerror("Error", "Start port must be ≤ end port.")
            return None, None, None
        return host, start, end

    # ── Start scan ────────────────────────────────────────────────────────────
    def start_scan(self):
        host, start, end = self._validate()
        if host is None:
            return

        self.scanning = True
        self.open_ports = []
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.save_btn.config(state="disabled")
        self.progress["value"] = 0
        self.progress["maximum"] = end - start + 1
        self._clear_results()
        self._log(f"Scanning {host}  ports {start}–{end} …\n")
        self.start_time = time.time()
        self._update_timer()

        threading.Thread(target=self._run_scan, args=(host, start, end),
                         daemon=True).start()

    # ── Core scanning logic ───────────────────────────────────────────────────
    def _run_scan(self, host, start, end):
        semaphore = threading.Semaphore(MAX_THREADS)
        threads = []
        total = end - start + 1
        scanned = [0]
        lock = threading.Lock()

        def scan_port(port):
            if not self.scanning:
                return
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(0.5)
                    if s.connect_ex((host, port)) == 0:
                        service = SERVICES.get(port, "Unknown")
                        with lock:
                            self.open_ports.append((port, service))
                        self._log(f"  Port {port:5d}  OPEN   [{service}]\n")
            except Exception:
                pass
            finally:
                with lock:
                    scanned[0] += 1
                    self.root.after(0, self._update_progress, scanned[0], total)
                semaphore.release()

        for port in range(start, end + 1):
            if not self.scanning:
                break
            semaphore.acquire()
            t = threading.Thread(target=scan_port, args=(port,), daemon=True)
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        self.root.after(0, self._scan_done)

    # ── UI updates (must run on main thread) ──────────────────────────────────
    def _update_progress(self, done, total):
        self.progress["value"] = done
        pct = int(done / total * 100)
        self.status_var.set(f"Scanning … {pct}%  ({done}/{total} ports checked)")

    def _update_timer(self):
        if self.scanning and self.start_time:
            elapsed = time.time() - self.start_time
            self.time_label.config(text=f"{elapsed:.1f}s")
            self.root.after(100, self._update_timer)

    def _scan_done(self):
        self.scanning = False
        elapsed = time.time() - self.start_time if self.start_time else 0
        found = len(self.open_ports)
        self._log(f"\n{'─'*40}\n")
        self._log(f"Scan complete in {elapsed:.1f}s — {found} open port(s) found.\n")
        self.status_var.set(f"Done. {found} open port(s) found in {elapsed:.1f}s.")
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        if found:
            self.save_btn.config(state="normal")

    def stop_scan(self):
        self.scanning = False
        self.status_var.set("Scan stopped by user.")
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        if self.open_ports:
            self.save_btn.config(state="normal")

    # ── Results helpers ───────────────────────────────────────────────────────
    def _log(self, text):
        self.root.after(0, self._append_text, text)

    def _append_text(self, text):
        self.result_box.config(state="normal")
        self.result_box.insert("end", text)
        self.result_box.see("end")
        self.result_box.config(state="disabled")

    def _clear_results(self):
        self.result_box.config(state="normal")
        self.result_box.delete("1.0", "end")
        self.result_box.config(state="disabled")

    def save_results(self):
        if not self.open_ports:
            messagebox.showinfo("Nothing to save", "No open ports to save.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt",
                                            filetypes=[("Text files", "*.txt")])
        if not path:
            return
        with open(path, "w") as f:
            f.write(f"Scan results — {self.host_var.get()}\n")
            f.write(f"Ports {self.start_var.get()}–{self.end_var.get()}\n")
            f.write("─" * 40 + "\n")
            for port, service in sorted(self.open_ports):
                f.write(f"Port {port:5d}  OPEN  [{service}]\n")
        messagebox.showinfo("Saved", f"Results saved to:\n{path}")


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    root = tk.Tk()
    app = PortScannerApp(root)
    root.mainloop()
