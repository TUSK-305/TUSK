"""TUSK deep scan: sweeps the files on this computer for malware, keyloggers,
spyware, backdoors and port-openers. Quick mode = places malware usually hides,
full mode = every drive."""
from __future__ import annotations

import os
import platform
import time

import psutil

from core.findings import ScanResult
from .file_scanner import FileScanner

IS_WIN = platform.system() == "Windows"

SKIP_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".svg", ".mp3", ".wav", ".flac", ".ogg",
            ".mp4", ".mkv", ".avi", ".mov", ".webm", ".ttf", ".otf", ".woff", ".woff2", ".pyc", ".mo", ".pak",
            ".log", ".etl", ".evtx", ".db-wal", ".db-shm", ".vmdk", ".vdi", ".qcow2", ".iso", ".pdb", ".lock",
            ".pyi", ".h", ".hpp", ".md", ".rst", ".map", ".po", ".pot"}
SKIP_NAMES = ("metadata", "readme", "changelog", "license", "copying", "authors", "news", "history")
# Library folders: only CRITICAL findings are reported (docs/code there mention scary APIs legitimately).
LIBRARY_PARTS = ("site-packages", "dist-packages", "windowsapps", ".rustup", ".cargo", "/go/pkg/", "\\go\\pkg\\",
                 "/.npm/", "\\npm-cache\\", "/.m2/", "/.gradle/", ".vscode", "jetbrains")
SKIP_DIRS_LINUX = ("/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/var/cache", "/var/log",
                   "/usr/share/doc", "/usr/share/locale", "/usr/share/icons", "/usr/share/fonts", "/lost+found",
                   "/usr/share/metasploit-framework", "/usr/share/exploitdb", "/usr/share/wordlists",
                   "/usr/share/seclists", "/usr/share/windows-resources", "/usr/share/webshells")
SKIP_DIRS_WIN = ("\\windows\\winsxs", "\\windows\\installer", "\\windows\\softwaredistribution",
                 "\\$recycle.bin", "\\system volume information", "\\windows\\servicing", "\\windows\\assembly")
# Trusted OS locations: only CRITICAL findings are reported there (legit tools use "scary" APIs).
TRUSTED = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\",
           "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/bin/", "/sbin/", "/lib/", "/usr/share/")
MAX_FILE = 80 * 1024 * 1024
TUSK_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def quick_locations() -> list[str]:
    home = os.path.expanduser("~")
    if IS_WIN:
        env = os.environ.get
        locs = [os.path.join(home, d) for d in ("Downloads", "Desktop", "Documents")] + [
            env("TEMP", ""), env("APPDATA", ""), env("LOCALAPPDATA", ""), env("PROGRAMDATA", ""),
            os.path.join(env("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"),
            r"C:\Users\Public", r"C:\Windows\Temp", r"C:\Windows\Tasks"]
    else:
        homes = [os.path.join("/home", h) for h in os.listdir("/home")] if os.path.isdir("/home") else []
        locs = homes + ["/root", "/tmp", "/var/tmp", "/dev/shm", "/etc", "/usr/local", "/opt", "/var/www",
                        "/var/spool/cron", "/srv"]
    seen, out = set(), []
    for p in locs:
        if p and os.path.isdir(p) and p not in seen:
            seen.add(p)
            out.append(p)
    return out


def full_locations() -> list[str]:
    if IS_WIN:
        return [p.mountpoint for p in psutil.disk_partitions(all=False) if "cdrom" not in p.opts and p.fstype]
    return ["/"]


class DeepScanner:
    def __init__(self, mode: str = "quick", progress=None, paths: list[str] | None = None):
        self.mode = mode
        self.paths = paths or (full_locations() if mode == "full" else quick_locations())
        self.progress = progress or (lambda done, current: None)
        self.stop = False

    def _skip_dir(self, path: str) -> bool:
        low = path.lower()
        if os.path.abspath(path).startswith(TUSK_DIR):   # don't flag TUSK's own signature files
            return True
        if IS_WIN:
            return any(s in low for s in SKIP_DIRS_WIN) or os.path.basename(low) in ("node_modules", ".git")
        return path.startswith(SKIP_DIRS_LINUX) or os.path.basename(path) in ("node_modules", ".git", "__pycache__")

    def scan(self) -> ScanResult:
        res = ScanResult("deep", f"{self.mode} scan: " + ", ".join(self.paths[:6]) + (" …" if len(self.paths) > 6 else ""))
        fs = FileScanner()
        t0 = time.time()
        files = skipped = 0
        bytes_read = 0
        flagged: dict[str, str] = {}
        res.info["mode"] = self.mode
        res.info["locations"] = self.paths
        try:
            for base in self.paths:
                for root, dirs, names in os.walk(base, onerror=lambda e: None):
                    if self._skip_dir(root):
                        dirs[:] = []
                        continue
                    dirs[:] = [d for d in dirs if not self._skip_dir(os.path.join(root, d))]
                    for name in names:
                        path = os.path.join(root, name)
                        ext = os.path.splitext(name)[1].lower()
                        try:
                            st = os.lstat(path)
                        except OSError:
                            continue
                        if not os.path.isfile(path) or os.path.islink(path) or st.st_size == 0:
                            continue
                        if ext in SKIP_EXT or st.st_size > MAX_FILE or name.lower().endswith(".d.ts") \
                                or name.lower().split(".")[0] in SKIP_NAMES:
                            skipped += 1
                            continue
                        before = len(res.findings)
                        fs._scan_disk_file(path, res)
                        files += 1
                        bytes_read += st.st_size
                        self._filter_new(res, before, path)
                        for f in res.findings[before:]:
                            flagged[path] = f.severity
                        if files % 25 == 0:
                            self.progress(files, path)
        except KeyboardInterrupt:
            res.errors.append("Scan stopped by user (partial results).")
        secs = time.time() - t0
        res.info["files_scanned"] = files
        res.info["files_skipped"] = f"{skipped} (media/fonts/huge files)"
        res.info["data_scanned"] = f"{bytes_read / 1e6:.0f} MB"
        res.info["duration"] = f"{int(secs // 60)}m {int(secs % 60)}s"
        res.info["flagged_files"] = len(flagged)
        res.errors = res.errors[:200]
        return res.finish()

    @staticmethod
    def _filter_new(res: ScanResult, start: int, path: str) -> None:
        """Keep only findings worth a human's attention for a whole-system sweep."""
        low = path.lower()
        trusted = (low.startswith(TRUSTED) if IS_WIN else path.startswith(TRUSTED)) \
            or any(part in low for part in LIBRARY_PARTS)
        keep = []
        for f in res.findings[start:]:
            if trusted:
                ok = f.severity == "critical" and f.category not in ("Test signature",) or f.category == "Disguise"
            else:
                ok = f.severity in ("critical", "high")
            if ok:
                keep.append(f)
        res.findings[start:] = keep
