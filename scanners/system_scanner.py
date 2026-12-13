"""TUSK system scanner: listening ports, live connections, processes, persistence,
keylogger indicators, firewall/AV status. Works on Windows and Linux (Kali)."""
from __future__ import annotations

import glob
import os
import platform
import re
import subprocess
import time

import psutil

from core.findings import ScanResult
from core.privileges import is_admin
from .file_scanner import FileScanner
from .port_scanner import RISKY, SERVICES

IS_WIN = platform.system() == "Windows"
SUSPICIOUS_TOOLS = {"nc", "ncat", "netcat", "socat", "mimikatz", "xmrig", "cpuminer", "minerd", "psexec",
                    "procdump", "lazagne", "logkeys", "pspy", "chisel", "frpc", "ngrok", "plink", "rclone"}
WIN_CORE = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
            "explorer.exe", "spoolsv.exe", "taskhostw.exe", "dwm.exe", "conhost.exe", "rundll32.exe"}
USER_WRITABLE = re.compile(r"(\\appdata\\local\\temp\\|\\temp\\|\\downloads\\|\\appdata\\roaming\\|\\public\\|"
                           r"^/tmp/|^/dev/shm/|^/var/tmp/|/downloads/)", re.I)


def _run(cmd: list[str], timeout: int = 25) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              errors="replace").stdout
    except Exception:
        return ""


class SystemScanner:
    def __init__(self, progress=None, deep: bool = True):
        self.progress = progress or (lambda msg: None)
        self.deep = deep

    def scan(self) -> ScanResult:
        res = ScanResult("system", platform.node() or "localhost")
        res.info["os"] = f"{platform.system()} {platform.release()} ({platform.version()})"
        res.info["admin"] = is_admin()
        res.info["boot_time"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(psutil.boot_time()))
        if not is_admin():
            res.add("info", "Privileges", "Scan ran without admin/root rights",
                    "Some processes, ports and persistence locations could not be inspected.")
        steps = [
            ("Listening ports", self._listening),
            ("Live connections", self._connections),
            ("Processes", self._processes),
            ("Keylogger indicators", self._keyloggers),
            ("Persistence / autostart", self._persistence),
            ("Firewall & antivirus", self._defences),
            ("Hosts file", self._hosts_file),
        ]
        for label, fn in steps:
            self.progress(label)
            try:
                fn(res)
            except Exception as exc:
                res.errors.append(f"{label}: {exc}")
        return res.finish()

    # ------------------------------------------------------------------ network
    def _proc_label(self, pid):
        try:
            p = psutil.Process(pid)
            return p.name(), (p.exe() or "")
        except Exception:
            return "?", ""

    def _listening(self, res: ScanResult) -> None:
        rows = []
        for c in psutil.net_connections(kind="inet"):
            if c.status != psutil.CONN_LISTEN and not (c.type == 2 and not c.raddr):
                continue
            if not c.laddr:
                continue
            name, exe = self._proc_label(c.pid) if c.pid else ("?", "")
            proto = "TCP" if c.type == 1 else "UDP"
            ip, port = c.laddr.ip, c.laddr.port
            rows.append({"proto": proto, "address": f"{ip}:{port}", "pid": c.pid, "process": name, "path": exe})
            if proto != "TCP":
                continue
            exposed = ip not in ("127.0.0.1", "::1", "localhost")
            loc = f"{proto} {ip}:{port} ← {name} (pid {c.pid})"
            if port in RISKY and exposed:
                sev, why = RISKY[port]
                res.add(sev, "Open port", f"Port {port} ({SERVICES.get(port, '?')}) open to the network", why, loc)
            if exe and USER_WRITABLE.search(exe):
                res.add("critical" if exposed else "high", "Backdoor",
                        "Program from a temp/download folder is listening for connections", exe, loc)
            if name.lower().replace(".exe", "") in SUSPICIOUS_TOOLS:
                res.add("high", "Backdoor", f"Hacking/tunnel tool '{name}' is listening", exe, loc)
        res.info["listening_ports"] = sorted(rows, key=lambda r: (r["proto"], int(r["address"].rsplit(":", 1)[1])))

    def _connections(self, res: ScanResult) -> None:
        rows = []
        for c in psutil.net_connections(kind="tcp"):
            if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
                continue
            name, exe = self._proc_label(c.pid) if c.pid else ("?", "")
            rip, rport = c.raddr.ip, c.raddr.port
            rows.append({"process": name, "pid": c.pid, "remote": f"{rip}:{rport}", "local": f"{c.laddr.ip}:{c.laddr.port}"})
            loc = f"{name} (pid {c.pid}) → {rip}:{rport}"
            if rport in (4444, 1337, 31337, 6666, 6667, 9999, 12345, 50050):
                res.add("critical", "C2", f"Outbound connection to backdoor/C2 port {rport}", exe, loc)
            if exe and USER_WRITABLE.search(exe) and not rip.startswith(("127.", "::1")):
                res.add("high", "C2", "Program from temp/download folder talks to the internet", exe, loc)
        res.info["established_connections"] = rows[:300]

    # ------------------------------------------------------------------ processes
    def _processes(self, res: ScanResult) -> None:
        count, suspicious_exes = 0, set()
        for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "username"]):
            count += 1
            name = (p.info["name"] or "").lower()
            exe = p.info["exe"] or ""
            cmd = " ".join(p.info["cmdline"] or [])
            loc = f"{p.info['name']} (pid {p.info['pid']})"
            if IS_WIN and name in WIN_CORE and exe and not exe.lower().startswith(("c:\\windows\\system32", "c:\\windows\\syswow64", "c:\\windows\\explorer.exe", "c:\\windows\\")):
                res.add("critical", "Masquerade", f"Fake Windows process '{name}' running from wrong folder", exe, loc)
            if name.replace(".exe", "") in SUSPICIOUS_TOOLS:
                res.add("high", "Tool", f"Hacking/miner/tunnel tool running: {name}", cmd[:200], loc)
            if exe and USER_WRITABLE.search(exe):
                res.add("medium", "Process", "Process running from a temp/download folder", exe, loc)
                suspicious_exes.add(exe)
            low = cmd.lower()
            if re.search(r"-(e|enc|encodedcommand)\s+[a-z0-9+/=]{30,}", low) and "powershell" in low:
                res.add("critical", "Process", "PowerShell running an encoded (hidden) command", cmd[:300], loc)
            if re.search(r"(/dev/tcp/|nc\s.*-e\s|bash\s+-i\s*>&)", low):
                res.add("critical", "Reverse shell", "Running reverse shell command line", cmd[:300], loc)
            if "stratum+tcp" in low or "xmrig" in low:
                res.add("critical", "Miner", "Crypto miner process", cmd[:300], loc)
        res.info["process_count"] = count
        if self.deep and suspicious_exes:
            fs = FileScanner()
            for exe in list(suspicious_exes)[:40]:
                sub = fs.scan(exe)
                for f in sub.findings:
                    if f.severity in ("critical", "high"):
                        res.add(f.severity, f.category, f.title, f.detail, f"{exe}")

    def _keyloggers(self, res: ScanResult) -> None:
        if IS_WIN:
            # processes importing keyboard-hook APIs that live in user-writable paths are scanned in _processes;
            # here we flag well-known hook-injection helper DLLs loaded into processes.
            hooks = 0
            for p in psutil.process_iter(["pid", "name"]):
                try:
                    for m in p.memory_maps():
                        path = m.path.lower()
                        if USER_WRITABLE.search(path) and path.endswith(".dll"):
                            hooks += 1
                            res.add("high", "Keylogger", "DLL from temp/download folder loaded into a process",
                                    m.path, f"{p.info['name']} (pid {p.info['pid']})")
                except Exception:
                    continue
            res.info["foreign_dlls_loaded"] = hooks
            return
        readers = []
        for fd in glob.glob("/proc/[0-9]*/fd/*"):
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith("/dev/input/event"):
                pid = int(fd.split("/")[2])
                name, exe = self._proc_label(pid)
                readers.append(f"{name} (pid {pid}) → {target}")
                benign = name in ("Xorg", "Xwayland", "systemd-logind", "gnome-shell", "kwin_wayland", "libinput",
                                  "acpid", "upowerd", "gsd-media-keys", "sway", "weston", "kded5", "plasmashell",
                                  "xfce4-power-manager", "lightdm", "gdm-x-session", "thermald")
                if not benign:
                    res.add("critical" if USER_WRITABLE.search(exe or "") else "high", "Keylogger",
                            "Process reads raw keyboard/input device", exe, f"{name} (pid {pid}) {target}")
        res.info["input_device_readers"] = readers
        if os.environ.get("LD_PRELOAD"):
            res.add("high", "Rootkit", "LD_PRELOAD is set (library injection)", os.environ["LD_PRELOAD"])
        if os.path.exists("/etc/ld.so.preload") and open("/etc/ld.so.preload").read().strip():
            res.add("critical", "Rootkit", "/etc/ld.so.preload is in use (classic userland rootkit)",
                    open("/etc/ld.so.preload").read().strip()[:200], "/etc/ld.so.preload")

    # ------------------------------------------------------------------ persistence
    def _persistence(self, res: ScanResult) -> None:
        entries = []
        fs = FileScanner()
        bad = re.compile(r"(powershell.*(-enc|-e\s|hidden|bypass|downloadstring|iex)|mshta|wscript|cscript|"
                         r"rundll32.*,|regsvr32.*/i:|certutil.*-urlcache|bitsadmin|/dev/tcp|curl.*\|\s*(ba)?sh|"
                         r"wget.*\|\s*(ba)?sh|nc\s.*-e|base64\s+-d)", re.I)

        def judge(value: str, where: str):
            entries.append({"where": where, "value": value[:300]})
            if bad.search(value):
                res.add("critical", "Persistence", "Autostart entry runs a suspicious command", value[:300], where)
            elif USER_WRITABLE.search(value):
                res.add("high", "Persistence", "Autostart entry points into temp/download folder", value[:300], where)

        if IS_WIN:
            import winreg
            keys = [(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                    (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")]
            for hive, path in keys:
                try:
                    with winreg.OpenKey(hive, path) as k:
                        i = 0
                        while True:
                            try:
                                n, v, _ = winreg.EnumValue(k, i)
                            except OSError:
                                break
                            judge(str(v), f"{'HKCU' if hive == winreg.HKEY_CURRENT_USER else 'HKLM'}\\{path}\\{n}")
                            i += 1
                except OSError:
                    continue
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon") as k:
                    for val, normal in (("Shell", "explorer.exe"), ("Userinit", "userinit.exe")):
                        try:
                            v = str(winreg.QueryValueEx(k, val)[0])
                            if normal not in v.lower() or v.lower().count(".exe") > 1:
                                res.add("critical", "Persistence", f"Winlogon {val} hijacked", v, f"HKLM\\...\\Winlogon\\{val}")
                        except OSError:
                            pass
            except OSError:
                pass
            for folder in (os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
                           os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\StartUp")):
                for f in glob.glob(os.path.join(folder, "*")):
                    if f.lower().endswith("desktop.ini"):
                        continue
                    judge(f, "Startup folder")
                    for x in fs.scan(f).findings:
                        if x.severity in ("critical", "high"):
                            res.add(x.severity, "Persistence", f"Startup item: {x.title}", x.detail, f)
            out = _run(["schtasks", "/query", "/fo", "LIST", "/v"], timeout=60)
            task = None
            for line in out.splitlines():
                if line.startswith("TaskName:"):
                    task = line.split(":", 1)[1].strip()
                elif line.strip().startswith("Task To Run:") and task and not task.startswith("\\Microsoft\\"):
                    judge(line.split(":", 1)[1].strip(), f"Scheduled task {task}")
        else:
            cron_files = ["/etc/crontab"] + glob.glob("/etc/cron.d/*") + glob.glob("/var/spool/cron/crontabs/*") \
                + glob.glob("/var/spool/cron/*")
            for cf in cron_files:
                try:
                    for line in open(cf, errors="replace"):
                        line = line.strip()
                        if line and not line.startswith("#") and not re.match(r"^\w+=", line):
                            judge(line, cf)
                except (OSError, IsADirectoryError):
                    continue
            user_out = _run(["crontab", "-l"])
            for line in user_out.splitlines():
                if line.strip() and not line.startswith("#"):
                    judge(line, "user crontab")
            units = glob.glob("/etc/systemd/system/*.service") + glob.glob(os.path.expanduser("~/.config/systemd/user/*.service"))
            for u in units:
                try:
                    txt = open(u, errors="replace").read()
                except OSError:
                    continue
                m = re.search(r"^ExecStart=(.*)$", txt, re.M)
                if m:
                    judge(m.group(1), u)
            homes = glob.glob("/home/*") + ["/root"]
            for h in homes:
                for rc in (".bashrc", ".zshrc", ".profile", ".bash_profile"):
                    p = os.path.join(h, rc)
                    try:
                        for line in open(p, errors="replace"):
                            if bad.search(line):
                                res.add("critical", "Persistence", f"Suspicious command in {rc}", line.strip()[:300], p)
                    except OSError:
                        pass
                ak = os.path.join(h, ".ssh", "authorized_keys")
                if os.path.exists(ak):
                    try:
                        n = sum(1 for l in open(ak) if l.strip() and not l.startswith("#"))
                        entries.append({"where": ak, "value": f"{n} SSH key(s)"})
                        if time.time() - os.path.getmtime(ak) < 7 * 86400:
                            res.add("medium", "Persistence", "SSH authorized_keys changed in the last 7 days", f"{n} keys", ak)
                    except OSError:
                        pass
            for p in glob.glob("/etc/rc.local") + glob.glob("/etc/init.d/*"):
                try:
                    if time.time() - os.path.getmtime(p) < 7 * 86400:
                        res.add("medium", "Persistence", "Startup script modified in the last 7 days", "", p)
                except OSError:
                    pass
            for p in glob.glob("/tmp/*") + glob.glob("/dev/shm/*") + glob.glob("/var/tmp/*"):
                try:
                    if os.path.isfile(p) and os.access(p, os.X_OK):
                        with open(p, "rb") as fh:
                            if fh.read(4) == b"\x7fELF":
                                res.add("high", "Dropper", "Executable binary sitting in a temp folder", "", p)
                except OSError:
                    pass
        res.info["autostart_entries"] = entries[:400]

    # ------------------------------------------------------------------ defences
    def _defences(self, res: ScanResult) -> None:
        if IS_WIN:
            fw = _run(["netsh", "advfirewall", "show", "allprofiles", "state"])
            res.info["firewall"] = " ".join(fw.split())[:300]
            if re.search(r"State\s+OFF", fw, re.I):
                res.add("high", "Defence", "Windows Firewall is OFF for at least one profile", "", "netsh advfirewall")
            av = _run(["powershell", "-NoProfile", "-Command",
                       "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json"])
            res.info["defender"] = av.strip()[:300]
            if '"RealTimeProtectionEnabled":  false' in av or '"RealTimeProtectionEnabled": false' in av:
                res.add("high", "Defence", "Microsoft Defender real-time protection is disabled", "", "Defender")
            excl = _run(["powershell", "-NoProfile", "-Command", "(Get-MpPreference).ExclusionPath"])
            if excl.strip() and "N/A" not in excl:
                res.add("medium", "Defence", "Defender has folder exclusions", excl.strip()[:300], "Defender")
        else:
            ufw = _run(["ufw", "status"])
            ipt = _run(["iptables", "-S"])
            res.info["firewall"] = (ufw.strip() or "ufw not installed") + " | iptables rules: " + str(len(ipt.splitlines()))
            if "inactive" in ufw.lower() and len(ipt.splitlines()) <= 3:
                res.add("low", "Defence", "No active firewall (ufw inactive, no iptables rules)", "", "firewall")

    def _hosts_file(self, res: ScanResult) -> None:
        path = r"C:\Windows\System32\drivers\etc\hosts" if IS_WIN else "/etc/hosts"
        watch = ("google", "microsoft", "windowsupdate", "virustotal", "kaspersky", "avast", "eset", "malwarebytes",
                 "bank", "paypal", "facebook", "apple", "github", "discord", "steam")
        try:
            for line in open(path, errors="replace"):
                line = line.split("#")[0].strip()
                if not line:
                    continue
                parts = line.split()
                for host in parts[1:]:
                    if any(w in host.lower() for w in watch):
                        res.add("high", "Hijack", f"hosts file redirects {host}", line, path)
        except OSError as exc:
            res.errors.append(f"hosts: {exc}")
