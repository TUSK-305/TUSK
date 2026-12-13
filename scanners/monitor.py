"""TUSK live monitor: watches this computer in real time and alerts on
new listening ports, new outbound connections, new processes and new
downloads (which are scanned automatically)."""
from __future__ import annotations

import os
import platform
import re
import time

import psutil

from core.findings import ScanResult
from .file_scanner import FileScanner
from .port_scanner import RISKY, SERVICES
from .system_scanner import SUSPICIOUS_TOOLS, USER_WRITABLE

IS_WIN = platform.system() == "Windows"
C2_PORTS = {4444, 1337, 31337, 6666, 6667, 9999, 12345, 50050, 5555}


def downloads_dirs() -> list[str]:
    dirs = []
    for home in [os.path.expanduser("~")] + ([os.path.join("/home", h) for h in os.listdir("/home")]
                                            if not IS_WIN and os.path.isdir("/home") else []):
        for sub in ("Downloads", "Desktop"):
            p = os.path.join(home, sub)
            if os.path.isdir(p) and p not in dirs:
                dirs.append(p)
    return dirs


class LiveMonitor:
    def __init__(self, on_event, interval: float = 2.0):
        self.on_event = on_event          # callback(severity, category, title, detail)
        self.interval = interval
        self.result = ScanResult("monitor", platform.node() or "localhost")
        self.events = 0
        self.watch_dirs = downloads_dirs()
        self.fs = FileScanner()

    # -------------------------------------------------------------- snapshots
    @staticmethod
    def _name(pid):
        try:
            p = psutil.Process(pid)
            return p.name(), p.exe() or ""
        except Exception:
            return "?", ""

    def _listening(self):
        out = {}
        for c in psutil.net_connections(kind="inet"):
            if c.status == psutil.CONN_LISTEN and c.laddr:
                out[(c.laddr.ip, c.laddr.port)] = c.pid
        return out

    def _outbound(self):
        out = {}
        for c in psutil.net_connections(kind="tcp"):
            if c.status == psutil.CONN_ESTABLISHED and c.raddr and not c.raddr.ip.startswith(("127.", "::1")):
                out[(c.pid, c.raddr.ip, c.raddr.port)] = True
        return out

    def _files(self):
        snap = {}
        for d in self.watch_dirs:
            try:
                for name in os.listdir(d):
                    p = os.path.join(d, name)
                    if os.path.isfile(p) and not name.endswith((".part", ".crdownload", ".tmp", ".download")):
                        st = os.stat(p)
                        snap[p] = (st.st_size, st.st_mtime)
            except OSError:
                continue
        return snap

    def _emit(self, sev, cat, title, detail="", loc=""):
        self.events += 1
        self.result.add(sev, cat, title, detail, loc)
        self.on_event(sev, cat, title, detail or loc)

    # -------------------------------------------------------------- loop
    def run(self, stop_check=lambda: False) -> ScanResult:
        listen = self._listening()
        outb = self._outbound()
        procs = set(psutil.pids())
        files = self._files()
        pending: dict[str, tuple] = {}
        self.result.info["watching"] = {
            "listening_ports": len(listen), "connections": len(outb), "processes": len(procs),
            "folders": ", ".join(self.watch_dirs) or "-"}
        self.on_event("info", "Monitor", "Baseline taken – watching for changes…",
                      f"{len(listen)} ports · {len(procs)} processes · folders: {', '.join(self.watch_dirs) or '-'}")
        started = time.time()
        try:
            while not stop_check():
                time.sleep(self.interval)
                # ---- new listening ports
                now_listen = self._listening()
                for (ip, port), pid in now_listen.items():
                    if (ip, port) in listen:
                        continue
                    name, exe = self._name(pid) if pid else ("?", "")
                    exposed = ip not in ("127.0.0.1", "::1")
                    if port in C2_PORTS or (exe and USER_WRITABLE.search(exe)):
                        sev = "critical"
                    elif port in RISKY and exposed:
                        sev = RISKY[port][0]
                    else:
                        sev = "medium" if exposed else "low"
                    self._emit(sev, "New port", f"{name} opened port {port} ({SERVICES.get(port, '?')})",
                               f"{ip}:{port}  {exe}", f"{ip}:{port}")
                listen = now_listen
                # ---- new outbound connections
                now_out = self._outbound()
                for (pid, rip, rport) in now_out:
                    if (pid, rip, rport) in outb:
                        continue
                    name, exe = self._name(pid) if pid else ("?", "")
                    if rport in C2_PORTS:
                        self._emit("critical", "Connection", f"{name} connected to backdoor/C2 port {rport}", f"{rip}:{rport}  {exe}")
                    elif exe and USER_WRITABLE.search(exe):
                        self._emit("high", "Connection", f"{name} (from temp/downloads) connected out", f"{rip}:{rport}  {exe}")
                    elif name.lower().replace(".exe", "") in SUSPICIOUS_TOOLS:
                        self._emit("high", "Connection", f"Tool {name} connected out", f"{rip}:{rport}")
                outb = now_out
                # ---- new processes
                now_procs = set(psutil.pids())
                for pid in now_procs - procs:
                    try:
                        p = psutil.Process(pid)
                        name, exe = p.name(), p.exe() or ""
                        cmd = " ".join(p.cmdline())
                    except Exception:
                        continue
                    low = cmd.lower()
                    if re.search(r"-(e|enc|encodedcommand)\s+[a-z0-9+/=]{30,}", low) and "powershell" in low:
                        self._emit("critical", "Process", "Hidden (encoded) PowerShell started", cmd[:200])
                    elif re.search(r"(/dev/tcp/|nc\s.*-e\s|bash\s+-i\s*>&|stratum\+tcp|xmrig)", low):
                        self._emit("critical", "Process", f"Reverse shell / miner started: {name}", cmd[:200])
                    elif name.lower().replace(".exe", "") in SUSPICIOUS_TOOLS:
                        self._emit("high", "Process", f"Hacking/tunnel tool started: {name}", cmd[:200])
                    elif exe and USER_WRITABLE.search(exe):
                        self._emit("medium", "Process", f"Program started from temp/downloads: {name}", exe)
                procs = now_procs
                # ---- new / changed downloads → scan when the file stops growing
                now_files = self._files()
                for path, sig in now_files.items():
                    if files.get(path) != sig:
                        pending[path] = sig
                for path, sig in list(pending.items()):
                    cur = now_files.get(path)
                    if cur is None:
                        pending.pop(path)
                        continue
                    if cur == sig and time.time() - cur[1] > 2:
                        pending.pop(path)
                        sub = self.fs.scan(path)
                        sev = {"DANGEROUS": "critical", "SUSPICIOUS": "medium", "CLEAN": "info"}[sub.verdict]
                        serious = [f for f in sub.findings if f.severity in ("critical", "high", "medium")]
                        top = serious[0].title if serious else "no threats found"
                        self._emit(sev, "Download", f"New file {os.path.basename(path)} → {sub.verdict}", top, path)
                    else:
                        pending[path] = cur
                files = now_files
        except KeyboardInterrupt:
            pass
        mins = int((time.time() - started) // 60)
        self.result.info["monitored_for"] = f"{mins} min"
        self.result.info["events"] = self.events
        return self.result.finish()
