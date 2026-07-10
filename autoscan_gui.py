#!/usr/bin/env python3
"""
Autoscan GUI - runs Kali Linux scanners against a target and saves output to a txt file.

Intended to run ON Kali Linux (or any system with the tools below installed and on PATH).
Requires: nmap (core). Optional, used automatically when installed and relevant:
nikto, whatweb, gobuster, enum4linux, sslscan, wpscan (run automatically against
any web service detected as WordPress).

Optionally also drives an OpenVAS/GVM scan (via the `python-gvm` package and a
reachable gvmd) when enabled and credentials are supplied - see openvas_scanner.py.

For authorized security testing only (systems you own, CTF targets, or engagements
with written permission).
"""

import os
import re
import sys
import shutil
import queue
import threading
import subprocess
import datetime
import urllib.error
import urllib.request
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox

from openvas_scanner import GVM_AVAILABLE, OpenVASScanner

RESULTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan_results")

COMMON_WORDLISTS = [
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
]

# Signatures checked against a page fetch when whatweb isn't available/decisive.
WORDPRESS_SIGNATURES = ("wp-content", "wp-includes", "wp-json", "wp-login.php")


def find_wordlist():
    for path in COMMON_WORDLISTS:
        if os.path.isfile(path):
            return path
    return None


class ScanStage:
    def __init__(self, name, cmd, note=None):
        self.name = name
        self.cmd = cmd
        self.note = note


class ScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Autoscan - Kali Scanner GUI")
        self.root.geometry("880x640")

        self.log_queue = queue.Queue()
        self.proc = None
        self.stop_requested = False
        self.worker = None
        self.openvas_scanner = None

        self._build_ui()
        self.root.after(80, self._poll_queue)

    # ---------- UI ----------
    def _build_ui(self):
        pad = {"padx": 8, "pady": 6}

        top = ttk.Frame(self.root)
        top.pack(fill="x", **pad)

        ttk.Label(top, text="Target (IP, hostname, or CIDR):").grid(row=0, column=0, sticky="w")
        self.target_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.target_var, width=40).grid(row=0, column=1, sticky="w", padx=6)

        ttk.Label(top, text="Scan depth:").grid(row=0, column=2, sticky="w", padx=(20, 0))
        self.depth_var = tk.StringVar(value="standard")
        ttk.Radiobutton(top, text="Standard", variable=self.depth_var, value="standard").grid(row=0, column=3, sticky="w")
        ttk.Radiobutton(top, text="Deep", variable=self.depth_var, value="deep").grid(row=0, column=4, sticky="w")

        ttk.Label(top, text="WPScan API token (optional):").grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.wpscan_token_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.wpscan_token_var, width=40, show="*").grid(
            row=1, column=1, sticky="w", padx=6, pady=(6, 0)
        )

        ov = ttk.LabelFrame(self.root, text="OpenVAS (GVM) scan - optional, slow")
        ov.pack(fill="x", padx=8, pady=(0, 6))

        self.openvas_var = tk.BooleanVar(value=False)
        ov_chk = ttk.Checkbutton(
            ov,
            text="Also run an OpenVAS/GVM scan against this target",
            variable=self.openvas_var,
            command=self._on_openvas_toggle,
        )
        ov_chk.grid(row=0, column=0, columnspan=4, sticky="w", padx=6, pady=(4, 2))
        self.openvas_chk = ov_chk
        if not GVM_AVAILABLE:
            ov_chk.configure(state="disabled")
            ttk.Label(
                ov,
                text="(requires the python-gvm package: pip install python-gvm)",
                foreground="gray",
            ).grid(row=1, column=0, columnspan=4, sticky="w", padx=6)

        ttk.Label(ov, text="GVM username:").grid(row=2, column=0, sticky="w", padx=6)
        self.gvm_user_var = tk.StringVar()
        self.gvm_user_entry = ttk.Entry(ov, textvariable=self.gvm_user_var, width=18, state="disabled")
        self.gvm_user_entry.grid(row=2, column=1, sticky="w", padx=6)

        ttk.Label(ov, text="GVM password:").grid(row=2, column=2, sticky="w", padx=6)
        self.gvm_pass_var = tk.StringVar()
        self.gvm_pass_entry = ttk.Entry(ov, textvariable=self.gvm_pass_var, width=18, show="*", state="disabled")
        self.gvm_pass_entry.grid(row=2, column=3, sticky="w", padx=6)

        ttk.Label(ov, text="GVM host (blank = local unix socket):").grid(row=3, column=0, columnspan=2, sticky="w", padx=6, pady=(0, 4))
        self.gvm_host_var = tk.StringVar()
        self.gvm_host_entry = ttk.Entry(ov, textvariable=self.gvm_host_var, width=18, state="disabled")
        self.gvm_host_entry.grid(row=3, column=2, columnspan=2, sticky="w", padx=6, pady=(0, 4))

        self.auth_var = tk.BooleanVar(value=False)
        auth_chk = ttk.Checkbutton(
            self.root,
            text="I confirm I am authorized to scan this target (own system, CTF box, or written permission).",
            variable=self.auth_var,
        )
        auth_chk.pack(fill="x", padx=8, pady=(0, 6))

        btns = ttk.Frame(self.root)
        btns.pack(fill="x", padx=8, pady=(0, 6))
        self.start_btn = ttk.Button(btns, text="Start Scan", command=self.start_scan)
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(btns, text="Stop", command=self.stop_scan, state="disabled")
        self.stop_btn.pack(side="left", padx=6)
        self.open_btn = ttk.Button(btns, text="Open Results Folder", command=self.open_results_folder)
        self.open_btn.pack(side="left", padx=6)

        self.status_var = tk.StringVar(value="Idle")
        ttk.Label(self.root, textvariable=self.status_var, foreground="blue").pack(fill="x", padx=8)

        self.log = scrolledtext.ScrolledText(self.root, wrap="word", font=("Consolas", 9))
        self.log.pack(fill="both", expand=True, padx=8, pady=8)
        self.log.configure(state="disabled")

    def _on_openvas_toggle(self):
        state = "normal" if self.openvas_var.get() else "disabled"
        self.gvm_user_entry.configure(state=state)
        self.gvm_pass_entry.configure(state=state)
        self.gvm_host_entry.configure(state=state)

    def open_results_folder(self):
        os.makedirs(RESULTS_DIR, exist_ok=True)
        try:
            if sys.platform.startswith("win"):
                os.startfile(RESULTS_DIR)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", RESULTS_DIR])
            else:
                subprocess.Popen(["xdg-open", RESULTS_DIR])
        except Exception as e:
            messagebox.showerror("Error", f"Could not open folder: {e}")

    # ---------- logging ----------
    def _log(self, text):
        self.log_queue.put(text)

    def _poll_queue(self):
        try:
            while True:
                line = self.log_queue.get_nowait()
                self.log.configure(state="normal")
                self.log.insert("end", line)
                self.log.see("end")
                self.log.configure(state="disabled")
        except queue.Empty:
            pass
        self.root.after(80, self._poll_queue)

    # ---------- validation ----------
    TARGET_RE = re.compile(
        r"^[A-Za-z0-9](?:[A-Za-z0-9\-\.]*[A-Za-z0-9])?(/\d{1,2})?$"
    )

    def _valid_target(self, target):
        return bool(target) and bool(self.TARGET_RE.match(target))

    # ---------- scan control ----------
    def start_scan(self):
        target = self.target_var.get().strip()
        if not self._valid_target(target):
            messagebox.showwarning("Invalid target", "Enter a valid IP, hostname, or CIDR range.")
            return
        if not self.auth_var.get():
            messagebox.showwarning(
                "Authorization required",
                "You must confirm you are authorized to scan this target before starting.",
            )
            return
        if shutil.which("nmap") is None:
            messagebox.showerror("nmap not found", "nmap is required and was not found on PATH.")
            return
        if self.openvas_var.get() and not (self.gvm_user_var.get().strip() and self.gvm_pass_var.get()):
            messagebox.showwarning(
                "GVM credentials required",
                "Enter a GVM username and password, or uncheck the OpenVAS scan option.",
            )
            return

        self.stop_requested = False
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status_var.set(f"Scanning {target} ...")
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

        self.worker = threading.Thread(
            target=self._run_scan, args=(target, self.depth_var.get()), daemon=True
        )
        self.worker.start()

    def stop_scan(self):
        self.stop_requested = True
        if self.proc is not None:
            try:
                self.proc.terminate()
            except Exception:
                pass
        if self.openvas_scanner is not None:
            self.openvas_scanner.request_stop()
        self._log("\n[!] Stop requested by user.\n")

    def _run_tool(self, cmd, label):
        """Run a command, stream output to the log, return combined output text."""
        if shutil.which(cmd[0]) is None:
            msg = f"[skip] {label}: '{cmd[0]}' not installed, skipping.\n"
            self._log(msg)
            return msg
        self._log(f"\n{'=' * 70}\n[+] {label}\n$ {' '.join(cmd)}\n{'=' * 70}\n")
        output_lines = [f"### {label}\n$ {' '.join(cmd)}\n"]
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            for line in self.proc.stdout:
                if self.stop_requested:
                    break
                self._log(line)
                output_lines.append(line)
            self.proc.wait(timeout=5)
        except Exception as e:
            err = f"[error running {label}: {e}]\n"
            self._log(err)
            output_lines.append(err)
        finally:
            self.proc = None
        return "".join(output_lines)

    def _run_scan(self, target, depth):
        report_sections = []
        started = datetime.datetime.now()
        report_sections.append(
            f"Autoscan report\nTarget: {target}\nDepth: {depth}\nStarted: {started}\n"
        )

        # ---- Stage 1: nmap discovery (service/version/OS + default safe scripts) ----
        if depth == "deep":
            nmap_cmd = ["nmap", "-Pn", "-sV", "-sC", "-O", "-p-", "-T4", target]
        else:
            nmap_cmd = ["nmap", "-Pn", "-sV", "-sC", "-O", "--top-ports", "1000", "-T4", target]
        nmap_out = self._run_tool(nmap_cmd, "nmap - port/service/OS discovery")
        report_sections.append(nmap_out)

        if self.stop_requested:
            self._finish(report_sections, target, started, aborted=True)
            return

        open_ports = self._parse_open_ports(nmap_out)
        self._log(f"\n[+] Detected open ports: {sorted(open_ports.keys()) or 'none'}\n")

        # ---- Stage 2: conditional follow-up scans based on discovered services ----
        web_ports = [p for p, svc in open_ports.items() if "http" in svc]
        if web_ports:
            for port in web_ports:
                scheme = "https" if "ssl" in open_ports[port] or "https" in open_ports[port] or port == 443 else "http"
                url = f"{scheme}://{target}:{port}"
                whatweb_out = self._run_tool(["whatweb", url], f"whatweb - tech fingerprint ({url})")
                report_sections.append(whatweb_out)
                if self.stop_requested:
                    break

                if self._detect_wordpress(url, whatweb_out):
                    self._log(f"\n[+] WordPress detected at {url}\n")
                    report_sections.append(self._run_wpscan(url, depth))
                    if self.stop_requested:
                        break

                report_sections.append(
                    self._run_tool(["nikto", "-h", url], f"nikto - web vuln scan ({url})")
                )
                if self.stop_requested:
                    break
                if depth == "deep":
                    wordlist = find_wordlist()
                    if wordlist:
                        report_sections.append(
                            self._run_tool(
                                ["gobuster", "dir", "-u", url, "-w", wordlist, "-q"],
                                f"gobuster - directory brute force ({url})",
                            )
                        )
                    else:
                        self._log("[skip] gobuster: no common wordlist found on this system.\n")

        if any(p in (443, 8443) or "ssl" in open_ports.get(p, "") for p in open_ports):
            for port in (p for p in open_ports if p in (443, 8443)):
                report_sections.append(
                    self._run_tool(["sslscan", f"{target}:{port}"], f"sslscan - TLS config ({target}:{port})")
                )
                if self.stop_requested:
                    break

        if any(p in (139, 445) for p in open_ports):
            report_sections.append(
                self._run_tool(["enum4linux", "-a", target], "enum4linux - SMB enumeration")
            )

        if self.stop_requested:
            self._finish(report_sections, target, started, aborted=True)
            return

        # ---- Stage 3: deep-mode extras ----
        if depth == "deep" and not self.stop_requested:
            report_sections.append(
                self._run_tool(
                    ["nmap", "-Pn", "--script", "vuln", "-p", ",".join(str(p) for p in open_ports) or "1-1000", target],
                    "nmap - vuln script scan",
                )
            )

        # ---- Stage 4: optional OpenVAS/GVM scan ----
        if self.openvas_var.get() and not self.stop_requested:
            report_sections.append(self._run_openvas_stage(target))

        self._finish(report_sections, target, started, aborted=self.stop_requested)

    def _run_openvas_stage(self, target):
        label = "OpenVAS/GVM - full vulnerability scan"
        self._log(f"\n{'=' * 70}\n[+] {label}\n{'=' * 70}\n")
        header = f"### {label}\n"

        if not GVM_AVAILABLE:
            msg = "[skip] python-gvm not installed, skipping OpenVAS scan.\n"
            self._log(msg)
            return header + msg

        try:
            self.openvas_scanner = OpenVASScanner(
                username=self.gvm_user_var.get().strip(),
                password=self.gvm_pass_var.get(),
                host=self.gvm_host_var.get().strip() or None,
                log=self._log,
            )
            report_text = self.openvas_scanner.scan(target)
        except Exception as e:
            err = f"[error running OpenVAS scan: {e}]\n"
            self._log(err)
            return header + err
        finally:
            self.openvas_scanner = None

        if report_text is None:
            msg = "[openvas] Scan did not complete (stopped or failed before a report was available).\n"
            self._log(msg)
            return header + msg

        self._log("[openvas] Scan complete.\n")
        return header + report_text

    def _detect_wordpress(self, url, whatweb_output=""):
        """Detect WordPress from whatweb's fingerprint, falling back to a direct
        page fetch (checked for wp-content/wp-includes/etc.) if whatweb didn't
        catch it or isn't installed."""
        if "wordpress" in whatweb_output.lower():
            return True
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                body = resp.read(50000).decode("utf-8", errors="ignore").lower()
                headers = str(resp.headers).lower()
        except (urllib.error.URLError, OSError, ValueError):
            return False
        return any(sig in body or sig in headers for sig in WORDPRESS_SIGNATURES)

    def _run_wpscan(self, url, depth):
        cmd = ["wpscan", "--url", url, "--no-banner", "--random-user-agent"]
        cmd += ["--enumerate", "vp,vt,tt,cb,dbe,u" if depth == "deep" else "vp,vt,u"]
        token = self.wpscan_token_var.get().strip()
        if token:
            cmd += ["--api-token", token]
        return self._run_tool(cmd, f"wpscan - WordPress vulnerability scan ({url})")

    def _parse_open_ports(self, nmap_output):
        """Parse lines like '80/tcp open  http    Apache httpd 2.4.41' from nmap output."""
        ports = {}
        for line in nmap_output.splitlines():
            m = re.match(r"^(\d+)/tcp\s+open\s+(\S+)", line.strip())
            if m:
                port = int(m.group(1))
                service = m.group(2).lower()
                ports[port] = service
        return ports

    def _finish(self, report_sections, target, started, aborted=False):
        os.makedirs(RESULTS_DIR, exist_ok=True)
        ts = started.strftime("%Y%m%d_%H%M%S")
        safe_target = re.sub(r"[^A-Za-z0-9_.\-]", "_", target)
        filename = os.path.join(RESULTS_DIR, f"scan_{safe_target}_{ts}.txt")

        finished = datetime.datetime.now()
        report_sections.append(
            f"\n{'=' * 70}\nFinished: {finished}\nDuration: {finished - started}\n"
            f"Status: {'ABORTED' if aborted else 'COMPLETE'}\n"
        )

        with open(filename, "w", encoding="utf-8") as f:
            f.write("\n".join(report_sections))

        self._log(f"\n[+] Report saved to: {filename}\n")
        self.status_var.set(f"{'Aborted' if aborted else 'Done'} - saved to {filename}")
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")


def main():
    root = tk.Tk()
    ScannerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
