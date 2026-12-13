"""TUSK file scanner: files, folders, ZIP/TAR archives, Office docs, PDFs, scripts, binaries."""
from __future__ import annotations

import hashlib
import io
import math
import os
import re
import tarfile
import zipfile
from collections import Counter

from core.findings import ScanResult
from .signatures import FILE_RULES, FILE_PREFILTER, DANGEROUS_EXT, ARCHIVE_EXT

MAX_READ = 64 * 1024 * 1024        # bytes read per file for signature matching
MAX_MEMBER = 48 * 1024 * 1024      # largest archive member inspected in memory
MAX_DEPTH = 4                      # nested archive depth
BOMB_RATIO = 150                   # compression ratio considered a zip bomb
BOMB_TOTAL = 2 * 1024 ** 3         # 2 GB uncompressed total

MAGIC = [
    (b"MZ", "Windows executable (PE)"),
    (b"\x7fELF", "Linux executable (ELF)"),
    (b"\xcf\xfa\xed\xfe", "macOS executable (Mach-O)"),
    (b"%PDF", "PDF document"),
    (b"PK\x03\x04", "ZIP archive / Office document"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE (legacy Office / MSI)"),
    (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x1f\x8b", "GZIP archive"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut (LNK)"),
    (b"{\\rtf", "RTF document"),
    (b"#!", "Script (shebang)"),
    (b"\x89PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"),
    (b"CD001", "ISO image"),
]
HARMLESS_EXT_FOR_EXEC_CHECK = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".jpeg", ".png",
                               ".gif", ".mp3", ".mp4", ".mov", ".avi", ".zip", ".csv", ".rtf"}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    counts = (data.count(bytes([b])) for b in range(256))
    return -sum(c / n * math.log2(c / n) for c in counts if c)


_ASCII_RUN = re.compile(rb"[\x20-\x7e\t]{5,}")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")


def extract_strings(data: bytes) -> bytes:
    """Like the 'strings' tool: ASCII + UTF-16LE text runs from a binary (much faster to match)."""
    ascii_part = b"\n".join(_ASCII_RUN.findall(data))
    wide_part = b"\n".join(m.replace(b"\x00", b"") for m in _UTF16_RUN.findall(data))
    return ascii_part + b"\n" + wide_part


def file_type(data: bytes) -> str:
    for sig, name in MAGIC:
        if data.startswith(sig):
            return name
    if len(data) > 0x8005 and data[0x8001:0x8006] == b"CD001":
        return "ISO image"
    sample = data[:4096]
    if sample and sum(32 <= b < 127 or b in (9, 10, 13) for b in sample) / len(sample) > 0.95:
        return "Text / script"
    return "Unknown binary"


def is_tusk_artifact(path: str) -> bool:
    """TUSK's own package/reports contain every signature as text – never flag them."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(400)
        if b"TUSK SECURITY REPORT" in head or b"<title>TUSK Report" in head or b'"tool": "TUSK"' in head:
            return True
        if head.startswith(b"PK") and os.path.getsize(path) < 5 * 1024 * 1024:
            with zipfile.ZipFile(path) as zf:
                names = set(zf.namelist())
                return any(n.endswith("tusk.py") for n in names) and any(n.endswith("scanners/signatures.py") for n in names)
    except Exception:
        return False
    return False


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def archive_summary(path: str) -> dict | None:
    """Size before/after extraction, file count and the list of entries — without extracting anything."""
    import shutil
    entries = []
    kind = None
    try:
        if zipfile.is_zipfile(path):
            kind = "ZIP"
            with zipfile.ZipFile(path) as zf:
                for i in zf.infolist():
                    if i.is_dir():
                        continue
                    entries.append({"name": i.filename, "size": i.file_size, "packed": i.compress_size,
                                    "encrypted": bool(i.flag_bits & 0x1),
                                    "modified": "%04d-%02d-%02d" % i.date_time[:3]})
        elif tarfile.is_tarfile(path):
            kind = "TAR"
            with tarfile.open(path) as tf:
                for m in tf.getmembers():
                    if m.isfile():
                        entries.append({"name": m.name, "size": m.size, "packed": None, "encrypted": False,
                                        "modified": __import__("time").strftime("%Y-%m-%d", __import__("time").localtime(m.mtime))})
        else:
            with open(path, "rb") as fh:
                head = fh.read(8)
            if head.startswith(b"7z\xbc\xaf\x27\x1c"):
                kind = "7-Zip"
                try:
                    import py7zr
                    with py7zr.SevenZipFile(path) as z:
                        for f in z.list():
                            if not f.is_directory:
                                entries.append({"name": f.filename, "size": f.uncompressed or 0, "packed": f.compressed,
                                                "encrypted": z.needs_password(), "modified": str(f.creation_time or "")[:10]})
                except ImportError:
                    pass
            elif head.startswith(b"Rar!"):
                kind = "RAR"
    except Exception:
        return None
    if not kind:
        return None
    archive_size = os.path.getsize(path)
    total = sum(e["size"] for e in entries)
    free = shutil.disk_usage(os.path.dirname(os.path.abspath(path))).free
    exts = Counter(os.path.splitext(e["name"])[1].lower() or "(none)" for e in entries)
    for e in entries:
        ext = os.path.splitext(e["name"])[1].lower()
        e["type"] = ext or "(none)"
        e["runs_code"] = ext in DANGEROUS_EXT
        e["size_h"] = human(e["size"])
    header = {
        "format": kind,
        "archive_size": human(archive_size),
        "extracted_size": human(total) if entries else "unknown (install py7zr / unrar)",
        "compression_ratio": f"{total / archive_size:.1f}x" if entries and archive_size else "-",
        "files_inside": len(entries),
        "executables_or_scripts": sum(e["runs_code"] for e in entries),
        "password_protected": sum(e["encrypted"] for e in entries),
        "free_space_here": human(free),
        "fits_on_disk": (total < free) if entries else None,
        "file_types": ", ".join(f"{k} ×{v}" for k, v in exts.most_common(12)),
    }
    return {"_header": header, "entries": entries}


class FileScanner:
    def __init__(self, progress=None, vt_key: str | None = None):
        self.progress = progress or (lambda msg: None)
        self.vt_key = vt_key or os.environ.get("VT_API_KEY")
        self.files_scanned = 0
        self.per_file: list[dict] = []

    # ------------------------------------------------------------------ public
    def scan(self, path: str) -> ScanResult:
        path = os.path.abspath(os.path.expanduser(path))
        res = ScanResult("file", path)
        if not os.path.exists(path):
            res.errors.append(f"Path not found: {path}")
            return res.finish()
        if os.path.isdir(path):
            for root, _dirs, files in os.walk(path):
                for name in files:
                    full = os.path.join(root, name)
                    self._scan_disk_file(full, res)
        else:
            summary = archive_summary(path)
            if summary:
                res.info["archive"] = summary.pop("_header")
                res.info["archive_contents"] = summary["entries"]
                if summary["entries"] and res.info["archive"].get("fits_on_disk") is False:
                    res.add("high", "Archive", "Not enough free disk space to extract this archive",
                            f"needs {res.info['archive']['extracted_size']}, free {res.info['archive']['free_space_here']}", path)
            self._scan_disk_file(path, res)
            if summary:
                self._grade_entries(path, res)
        res.info["files_scanned"] = self.files_scanned
        res.info["files"] = self.per_file[:500]
        return res.finish()

    def _grade_entries(self, path: str, res: ScanResult) -> None:
        order = ["critical", "high", "medium", "low", "info"]
        for e in res.info.get("archive_contents", []):
            prefix = f"{path} ➜ {e['name']}"
            sevs = [f.severity for f in res.findings if f.category != "File type"
                    and (f.location == prefix or f.location.startswith(prefix + " ➜ "))]
            worst = min(sevs, key=order.index) if sevs else None
            e["verdict"] = ("DANGEROUS" if worst in ("critical", "high") else "SUSPICIOUS" if worst == "medium"
                            else "CLEAN") if not e.get("encrypted") else "LOCKED (password)"

    # ------------------------------------------------------------------ internals
    def _scan_disk_file(self, path: str, res: ScanResult) -> None:
        self.progress(f"Scanning {path}")
        if is_tusk_artifact(path):
            res.info.setdefault("skipped_tusk_files", []).append(path)
            return
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                data = fh.read(MAX_READ)
        except (OSError, PermissionError) as exc:
            res.errors.append(f"{path}: {exc}")
            return
        self._scan_bytes(os.path.basename(path), path, data, size, res, depth=0, hash_full_path=path)

    def _hashes(self, data: bytes, full_path: str | None) -> dict:
        h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
        if full_path and os.path.getsize(full_path) > len(data):
            with open(full_path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    for x in h.values():
                        x.update(chunk)
        else:
            for x in h.values():
                x.update(data)
        return {k: v.hexdigest() for k, v in h.items()}

    def _scan_bytes(self, name: str, location: str, data: bytes, size: int, res: ScanResult,
                    depth: int, hash_full_path: str | None = None) -> None:
        self.files_scanned += 1
        before = len(res.findings)
        ext = os.path.splitext(name)[1].lower()
        ftype = file_type(data)
        ent = round(entropy(data[: 4 * 1024 * 1024]), 2)
        hashes = self._hashes(data, hash_full_path)
        entry = {"file": location, "size": size, "type": ftype, "entropy": ent, "sha256": hashes["sha256"]}

        # ---- name tricks
        lower = name.lower()
        if "‮" in name:
            res.add("critical", "Disguise", "Right-to-left override character in filename",
                    "The name is visually reversed to hide the real extension.", location)
        parts = lower.split(".")
        if len(parts) >= 3 and "." + parts[-1] in DANGEROUS_EXT and "." + parts[-2] in HARMLESS_EXT_FOR_EXEC_CHECK:
            res.add("high", "Disguise", "Double extension", f"'{name}' pretends to be .{parts[-2]} but is .{parts[-1]}", location)
        if " " * 6 in name:
            res.add("medium", "Disguise", "Filename padded with spaces to hide extension", name, location)

        # ---- type vs extension
        is_exec = ftype.startswith(("Windows executable", "Linux executable", "macOS executable"))
        if is_exec and ext in HARMLESS_EXT_FOR_EXEC_CHECK:
            res.add("critical", "Disguise", "Executable disguised as a document/media file",
                    f"Extension is {ext} but content is {ftype}.", location)
        if ext in DANGEROUS_EXT:
            res.add("low" if depth == 0 else "medium", "File type", f"Executable / script file type ({ext})",
                    "This file type can run code when opened.", location)
        if is_exec:
            self._pe_elf_checks(data, location, res)

        # ---- entropy
        if ent > 7.4 and is_exec:
            res.add("medium", "Packing", "Very high entropy executable (packed or encrypted)", f"entropy={ent}", location)

        # ---- signatures (ASCII + UTF-16 view)
        views = [data] if ftype in ("Text / script", "Script (shebang)", "RTF document") else [extract_strings(data)]
        hits: dict[str, set] = {}
        lowered = [v.lower() for v in views]
        for (rx, sev, cat, title), lits in zip(FILE_RULES, FILE_PREFILTER):
            if lits is not None and not any(lit.encode() in lw for lit in lits for lw in lowered):
                continue
            if cat == "Macro" and not (ftype.startswith("OLE") or lower.endswith("vbaproject.bin")
                                       or ext in (".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".bas", ".vba", ".vbs")):
                continue
            for view in views:
                m = rx.search(view)
                if m:
                    if is_exec and sev in ("high", "medium") and cat in ("Keylogger", "Spyware", "Injection", "Downloader", "Evasion", "Stealer", "Persistence", "Network"):
                        sev = "medium" if sev == "high" else "low"   # single API names are common in legit software
                    snippet = m.group(0)[:120].decode("latin-1", "replace")
                    res.add(sev, cat, title, f"matched: {snippet!r}", location)
                    hits.setdefault(cat, set()).add(title)
                    break
        self._behaviour_combos(hits, location, res)

        # ---- format-specific
        if ftype == "PDF document":
            self._pdf_checks(data, location, res)
        if ftype.startswith("OLE"):
            if any(k in data for k in (b"VBA", b"_VBA_PROJECT", b"Macros")):
                res.add("high", "Macro", "Legacy Office file contains VBA macros", "", location)
        if ftype == "Windows shortcut (LNK)":
            flat = data.replace(b"\x00", b"").lower()
            if any(k in flat for k in (b"powershell", b"cmd.exe", b"mshta", b"wscript", b"rundll32", b"http")):
                res.add("high", "Disguise", "Shortcut (LNK) launches a command/script", "", location)

        # ---- archives
        if depth < MAX_DEPTH and (ftype.startswith("ZIP") or ext in ARCHIVE_EXT or ftype.startswith(("GZIP",))):
            self._archive(name, location, data, res, depth)
        elif ftype in ("RAR archive", "7-Zip archive"):
            self._seven_or_rar(location, data, ftype, res, depth)

        # ---- reputation
        if self.vt_key and depth == 0:
            self._virustotal(hashes["sha256"], location, res)

        entry["findings"] = len(res.findings) - before
        entry["md5"] = hashes["md5"]
        self.per_file.append(entry)

    # ------------------------------------------------------------------ helpers
    def _behaviour_combos(self, hits: dict, location: str, res: ScanResult) -> None:
        has = lambda *cats: all(c in hits for c in cats)  # noqa: E731
        exfil = any(c in hits for c in ("Network", "Downloader", "Stealer", "Reverse shell"))
        if "Keylogger" in hits and (exfil or "Persistence" in hits):
            res.add("critical", "Keylogger", "Keylogger behaviour: captures keys AND sends/persists",
                    ", ".join(sorted(hits["Keylogger"])), location)
        if has("Injection") and len(hits["Injection"]) >= 2:
            res.add("critical", "Injection", "Full process-injection chain", ", ".join(sorted(hits["Injection"])), location)
        if has("Downloader", "Persistence"):
            res.add("high", "Dropper", "Downloads payloads and installs persistence", "", location)
        if has("Spyware") and exfil:
            res.add("high", "Spyware", "Collects screen/clipboard/audio and has network capability", "", location)

    def _pe_elf_checks(self, data: bytes, location: str, res: ScanResult) -> None:
        if b"UPX0" in data[:4096] or b"UPX!" in data[:4096]:
            res.add("medium", "Packing", "Packed with UPX", "Packing hides the real code from scanners.", location)
        for marker, label in ((b".themida", "Themida"), (b".vmp0", "VMProtect"), (b"MPRESS1", "MPRESS"), (b".aspack", "ASPack")):
            if marker in data[:8192]:
                res.add("high", "Packing", f"Protected with {label}", "", location)
        if data.startswith(b"MZ"):
            try:
                import pefile  # optional dependency
                pe = pefile.PE(data=data, fast_load=True)
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]])
                sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
                if sec.VirtualAddress == 0:
                    res.add("low", "Signature", "Executable is not digitally signed", "", location)
                for s in pe.sections:
                    if s.Characteristics & 0x20000000 and s.Characteristics & 0x80000000:
                        res.add("medium", "Packing", "Writable + executable section", s.Name.rstrip(b"\x00").decode(errors="replace"), location)
            except ImportError:
                pass
            except Exception:
                res.add("medium", "Format", "Malformed PE header", "Corrupted or deliberately broken executable.", location)

    def _pdf_checks(self, data: bytes, location: str, res: ScanResult) -> None:
        checks = [
            (b"/JavaScript", "high", "PDF contains JavaScript"), (b"/JS", "medium", "PDF JavaScript action"),
            (b"/OpenAction", "medium", "PDF runs an action when opened"), (b"/AA", "low", "PDF additional actions"),
            (b"/Launch", "critical", "PDF can launch external programs"), (b"/EmbeddedFile", "high", "PDF has embedded files"),
            (b"/SubmitForm", "medium", "PDF submits form data"), (b"/URI", "info", "PDF contains links"),
            (b"/RichMedia", "medium", "PDF embeds Flash/rich media"), (b"/ObjStm", "low", "PDF uses object streams (can hide content)"),
        ]
        for key, sev, title in checks:
            if key in data:
                res.add(sev, "PDF", title, "", location)

    def _archive(self, name: str, location: str, data: bytes, res: ScanResult, depth: int) -> None:
        bio = io.BytesIO(data)
        if zipfile.is_zipfile(bio):
            try:
                zf = zipfile.ZipFile(bio)
            except Exception as exc:
                res.add("medium", "Archive", "Corrupted ZIP structure", str(exc), location)
                return
            infos = zf.infolist()
            total = sum(i.file_size for i in infos)
            packed = sum(i.compress_size for i in infos) or 1
            if total > BOMB_TOTAL or (total / packed > BOMB_RATIO and total > 50 * 1024 * 1024):
                res.add("critical", "Archive", "Zip bomb", f"{total/1e6:.0f} MB from {packed/1e6:.1f} MB", location)
                return
            names = [i.filename for i in infos]
            if any(n.endswith("vbaProject.bin") for n in names):
                res.add("high", "Macro", "Office document contains VBA macros", "", location)
            if any("oleObject" in n or n.endswith(".bin") and "embeddings" in n for n in names):
                res.add("medium", "Office", "Office document embeds OLE objects", "", location)
            for info in infos:
                mloc = f"{location} ➜ {info.filename}"
                if info.filename.startswith(("/", "\\")) or ".." in info.filename.replace("\\", "/").split("/"):
                    res.add("critical", "Archive", "Path traversal entry (Zip Slip)", info.filename, mloc)
                if info.flag_bits & 0x1:
                    res.add("medium", "Archive", "Password-protected entry (cannot be inspected)",
                            "Malware is often sent in encrypted ZIPs to dodge antivirus.", mloc)
                    continue
                if info.is_dir() or info.file_size > MAX_MEMBER:
                    if info.file_size > MAX_MEMBER:
                        res.errors.append(f"Skipped large member {mloc} ({info.file_size} bytes)")
                    continue
                try:
                    member = zf.read(info)
                except Exception as exc:
                    res.errors.append(f"{mloc}: {exc}")
                    continue
                self._scan_bytes(os.path.basename(info.filename), mloc, member, info.file_size, res, depth + 1)
            return
        bio.seek(0)
        try:
            with tarfile.open(fileobj=bio, mode="r:*") as tf:
                for m in tf.getmembers():
                    mloc = f"{location} ➜ {m.name}"
                    if m.name.startswith("/") or ".." in m.name.split("/"):
                        res.add("critical", "Archive", "Path traversal entry", m.name, mloc)
                    if m.issym() or m.islnk():
                        res.add("medium", "Archive", "Archive contains links", f"{m.name} -> {m.linkname}", mloc)
                    if not m.isfile() or m.size > MAX_MEMBER:
                        continue
                    if m.mode & 0o4000:
                        res.add("high", "Archive", "SUID executable inside archive", "", mloc)
                    fh = tf.extractfile(m)
                    if fh:
                        self._scan_bytes(os.path.basename(m.name), mloc, fh.read(), m.size, res, depth + 1)
            return
        except Exception:
            pass
        if data[:2] == b"\x1f\x8b":  # plain .gz
            import gzip
            try:
                inner = gzip.decompress(data)[:MAX_MEMBER]
                self._scan_bytes(name[:-3] or "inner", f"{location} ➜ (gunzip)", inner, len(inner), res, depth + 1)
            except Exception as exc:
                res.errors.append(f"{location}: {exc}")

    def _seven_or_rar(self, location: str, data: bytes, ftype: str, res: ScanResult, depth: int) -> None:
        if ftype.startswith("7-Zip"):
            try:
                import py7zr  # optional
                with py7zr.SevenZipFile(io.BytesIO(data)) as z:
                    if z.needs_password():
                        res.add("medium", "Archive", "Password-protected 7z archive", "", location)
                        return
                    for fname, bio in (z.readall() or {}).items():
                        blob = bio.read()[:MAX_MEMBER]
                        self._scan_bytes(os.path.basename(fname), f"{location} ➜ {fname}", blob, len(blob), res, depth + 1)
                    return
            except ImportError:
                pass
            except Exception as exc:
                res.errors.append(f"{location}: {exc}")
                return
        res.add("info", "Archive", f"{ftype} contents not inspected",
                "Install 'py7zr' (7z) or extract it first and scan the folder for a deep scan.", location)

    def _virustotal(self, sha256: str, location: str, res: ScanResult) -> None:
        try:
            import requests
            r = requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}",
                             headers={"x-apikey": self.vt_key}, timeout=15)
            if r.status_code == 404:
                res.add("info", "Reputation", "Unknown to VirusTotal", "File was never uploaded to VirusTotal.", location)
                return
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
            sev = "critical" if mal >= 5 else "high" if mal >= 1 else "medium" if sus else "info"
            res.add(sev, "Reputation", f"VirusTotal: {mal} engines say malicious, {sus} suspicious", str(stats), location)
        except Exception as exc:
            res.errors.append(f"VirusTotal lookup failed: {exc}")
