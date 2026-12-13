"""Write TUSK scan results to JSON + a styled, self-contained HTML report."""
from __future__ import annotations

import html
import json
import os
import re
import datetime as _dt

from .findings import ScanResult

REPORT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports")

SEV_COLOR = {
    "critical": "#ff3b5c",
    "high": "#ff8a3d",
    "medium": "#ffd23d",
    "low": "#4db8ff",
    "info": "#9a9a9a",
}
VERDICT_COLOR = {"CLEAN": "#3ddc84", "SUSPICIOUS": "#ffd23d", "DANGEROUS": "#ff3b5c"}


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text)[:60].strip("_") or "target"


def _render_info(value, depth=0) -> str:
    if isinstance(value, dict):
        rows = "".join(
            f"<tr><th>{html.escape(str(k))}</th><td>{_render_info(v, depth + 1)}</td></tr>" for k, v in value.items()
        )
        return f"<table class='kv'>{rows}</table>"
    if isinstance(value, (list, tuple)):
        if not value:
            return "<span class='muted'>—</span>"
        if all(not isinstance(v, (dict, list)) for v in value):
            return "<br>".join(html.escape(str(v)) for v in value[:200])
        return "".join(f"<div class='nested'>{_render_info(v, depth + 1)}</div>" for v in value[:200])
    if value in (None, ""):
        return "<span class='muted'>—</span>"
    return html.escape(str(value))


SAVED_DIR = os.path.join(REPORT_DIR, "saved")
LINE = "=" * 50
SUB = "-" * 50


def _section(title: str) -> list[str]:
    return ["", LINE, title.center(50).rstrip(), LINE, ""]


def _flat(value, indent: str = "  ") -> list[str]:
    if isinstance(value, dict):
        return [f"{indent}{k:<14}: {v}" for k, v in value.items()]
    if isinstance(value, (list, tuple)) and value and all(isinstance(v, dict) for v in value) \
            and len({tuple(v.keys()) for v in value}) == 1:
        keys = list(value[0].keys())
        widths = [min(40, max(len(str(k)), *(len(str(v.get(k, ""))) for v in value))) for k in keys]
        row = lambda cells: indent + "  ".join(str(c)[:w].ljust(w) for c, w in zip(cells, widths))  # noqa: E731
        return [row([k.upper() for k in keys]), indent + "  ".join("-" * w for w in widths)] + \
            [row([v.get(k, "") for k in keys]) for v in value]
    if isinstance(value, (list, tuple)):
        out = []
        for v in value:
            if isinstance(v, dict):
                out.append(indent + " | ".join(f"{k}={x}" for k, x in v.items()))
            else:
                out.append(f"{indent}{v}")
        return out or [indent + "-"]
    return [f"{indent}{value}"]


def _system_info() -> list[str]:
    import getpass
    import platform
    import shutil
    import time
    out = []
    try:
        import psutil
        boot = psutil.boot_time()
        up = int(time.time() - boot)
        out.append(f"Uptime        : {up // 86400}d {up % 86400 // 3600}h {up % 3600 // 60}m")
        out.append(f"CPU usage     : {psutil.cpu_percent(interval=0.3)}%")
        vm = psutil.virtual_memory()
        out.append(f"Memory        : {vm.used / 1e9:.1f} GB / {vm.total / 1e9:.1f} GB ({vm.percent}%)")
        users = sorted({u.name for u in psutil.users()})
        out.append(f"Logged users  : {', '.join(users) or '-'}")
    except Exception:
        pass
    out.insert(0, f"Hostname      : {platform.node()}")
    out.insert(1, f"OS            : {platform.system()} {platform.release()}")
    try:
        out.insert(2, f"User          : {getpass.getuser()}")
    except Exception:
        pass
    out.append("")
    out.append("Disk Usage:")
    try:
        import psutil
        for part in psutil.disk_partitions(all=False):
            try:
                du = shutil.disk_usage(part.mountpoint)
                out.append(f"  {part.mountpoint[:24]:<24} {du.used / 1e9:7.1f} GB used / {du.total / 1e9:7.1f} GB  ({du.used / du.total * 100:.0f}%)")
            except Exception:
                continue
    except Exception:
        pass
    return out


def write_text(result: ScanResult, path: str) -> None:
    d = result.to_dict()
    L = [LINE, "TUSK SECURITY REPORT".center(50).rstrip(), "305 is the best".center(50).rstrip(), LINE, ""]
    L += [f"Scan Type     : {d['scan_type'].upper()}", f"Target        : {d['target']}",
          f"Started       : {d['started']}", f"Finished      : {d['finished']}",
          f"Risk Score    : {d['risk_score']}/100", f"Verdict       : {d['verdict']}",
          "Findings      : " + "  ".join(f"{k.upper()}={v}" for k, v in d["counts"].items())]
    L += _section("FINDINGS")
    if not d["findings"]:
        L.append("No threats found.")
    for f in d["findings"]:
        L += [f"[{f['severity'].upper()}] {f['category']}", f"  Finding     : {f['title']}"]
        if f["detail"]:
            L.append(f"  Detail      : {f['detail']}")
        if f["location"]:
            L.append(f"  Location    : {f['location']}")
        L.append(SUB)
    L += _section("COLLECTED INFORMATION")
    for k, v in d["info"].items():
        if isinstance(v, (list, dict)):
            L.append(f"{k}:")
            L += _flat(v)
        else:
            L.append(f"{k:<14}: {v}")
    L += _section("SYSTEM INFORMATION")
    L += _system_info()
    if d["errors"]:
        L += _section("NOT CHECKED")
        L += [f"- {e}" for e in d["errors"]]
    L += ["", LINE, "Report File   : reports/report.txt", "HTML Report   : reports/report.html", LINE, ""]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))


def cleanup() -> int:
    """Delete everything in reports/ except the 'saved' folder. Returns files removed."""
    removed = 0
    if not os.path.isdir(REPORT_DIR):
        return 0
    for name in os.listdir(REPORT_DIR):
        p = os.path.join(REPORT_DIR, name)
        if os.path.isfile(p) and name != ".keep":
            try:
                os.remove(p)
                removed += 1
            except OSError:
                pass
    return removed


def keep_copy(result: ScanResult) -> str:
    """Copy the current report into reports/saved/ with a timestamp."""
    import shutil
    os.makedirs(SAVED_DIR, exist_ok=True)
    stamp = _dt.datetime.now().strftime("%Y-%m-%d_%H-%M")
    base = os.path.join(SAVED_DIR, f"{result.scan_type}_{_slug(result.target)}_{stamp}")
    for ext in (".txt", ".html", ".json"):
        src = os.path.join(REPORT_DIR, "report" + ext)
        if os.path.exists(src):
            shutil.copy2(src, base + ext)
    return base + ".txt"


def save(result: ScanResult) -> tuple[str, str]:
    """Write reports/report.txt, report.html and report.json (replacing the previous scan)."""
    os.makedirs(REPORT_DIR, exist_ok=True)
    cleanup()
    base = os.path.join(REPORT_DIR, "report")
    data = result.to_dict()

    with open(base + ".json", "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False, default=str)
    write_text(result, base + ".txt")

    counts = data["counts"]
    vcol = VERDICT_COLOR[data["verdict"]]
    chips = "".join(
        f"<div class='chip' style='--c:{SEV_COLOR[s]}'><b>{counts.get(s, 0)}</b><span>{s.upper()}</span></div>"
        for s in ["critical", "high", "medium", "low", "info"]
    )
    rows = "".join(
        f"<tr><td><span class='sev' style='--c:{SEV_COLOR[f['severity']]}'>{f['severity'].upper()}</span></td>"
        f"<td>{html.escape(f['category'])}</td><td><b>{html.escape(f['title'])}</b>"
        f"<div class='detail'>{html.escape(f['detail'])}</div></td>"
        f"<td class='loc'>{html.escape(f['location'])}</td></tr>"
        for f in data["findings"]
    ) or "<tr><td colspan='4' class='muted' style='text-align:center;padding:28px'>No threats found ✔</td></tr>"
    errors = "".join(f"<li>{html.escape(str(e))}</li>" for e in data["errors"])

    page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TUSK Report — {html.escape(result.target)}</title>
<style>
:root{{--bg:#07070a;--panel:#111116;--line:#25252d;--txt:#e6e6ea;--mut:#8b8b96}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(1200px 600px at 10% -10%,#1d1d24,transparent),var(--bg);
color:var(--txt);font:14px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif}}
.wrap{{max-width:1180px;margin:0 auto;padding:36px 24px 60px}}
.hero{{display:flex;gap:28px;align-items:center;padding:28px;border:1px solid var(--line);border-radius:18px;
background:linear-gradient(135deg,#15151b,#0b0b0f)}}
.logo{{font-size:46px;font-weight:800;letter-spacing:14px;background:linear-gradient(90deg,#8a8a8a,#fff,#9a9a9a);
-webkit-background-clip:text;color:transparent}}
.sub{{color:var(--mut);letter-spacing:4px;font-size:12px}}
.gauge{{margin-left:auto;text-align:center}}
.ring{{width:132px;height:132px;border-radius:50%;display:grid;place-items:center;
background:conic-gradient({vcol} {data['risk_score']*3.6}deg,#24242b 0)}}
.ring div{{width:106px;height:106px;border-radius:50%;background:#0d0d11;display:grid;place-items:center}}
.ring b{{font-size:34px}}.verdict{{margin-top:10px;font-weight:700;letter-spacing:3px;color:{vcol}}}
.meta{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:22px 0}}
.meta div{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:12px 16px}}
.meta span{{display:block;color:var(--mut);font-size:11px;letter-spacing:2px;text-transform:uppercase}}
.chips{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:26px}}
.chip{{flex:1;min-width:120px;background:var(--panel);border:1px solid var(--line);border-top:3px solid var(--c);
border-radius:12px;padding:14px;text-align:center}}.chip b{{display:block;font-size:26px;color:var(--c)}}
.chip span{{color:var(--mut);font-size:11px;letter-spacing:2px}}
h2{{font-size:13px;letter-spacing:4px;color:var(--mut);text-transform:uppercase;margin:30px 0 12px}}
table{{width:100%;border-collapse:collapse}}
.findings{{background:var(--panel);border:1px solid var(--line);border-radius:14px;overflow:hidden}}
.findings th{{text-align:left;font-size:11px;letter-spacing:2px;color:var(--mut);padding:12px 14px;border-bottom:1px solid var(--line)}}
.findings td{{padding:12px 14px;border-bottom:1px solid #1b1b21;vertical-align:top}}
.sev{{display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:700;color:var(--c);
border:1px solid var(--c);background:color-mix(in srgb,var(--c) 12%,transparent)}}
.detail{{color:var(--mut);margin-top:4px;word-break:break-word}}.loc{{color:var(--mut);font-family:Consolas,monospace;font-size:12px;word-break:break-all;max-width:280px}}
.kv{{background:var(--panel);border:1px solid var(--line);border-radius:12px}}
.kv th{{text-align:left;width:220px;color:var(--mut);font-weight:600;padding:8px 14px;border-bottom:1px solid #1b1b21;vertical-align:top}}
.kv td{{padding:8px 14px;border-bottom:1px solid #1b1b21;word-break:break-word;font-family:Consolas,monospace;font-size:12.5px}}
.kv .kv{{border:0;background:transparent}}.nested{{margin:4px 0}}.muted{{color:var(--mut)}}
footer{{margin-top:40px;text-align:center;color:var(--mut);font-size:12px;letter-spacing:3px}}
</style></head><body><div class="wrap">
<div class="hero"><div><div class="logo">TUSK</div><div class="sub">SECURITY SCAN REPORT · BUILD · BREAK · SECURE</div></div>
<div class="gauge"><div class="ring"><div><b>{data['risk_score']}</b></div></div><div class="verdict">{data['verdict']}</div></div></div>
<div class="meta"><div><span>Scan type</span>{html.escape(data['scan_type'].upper())}</div>
<div><span>Target</span>{html.escape(data['target'])}</div><div><span>Started</span>{data['started']}</div>
<div><span>Finished</span>{data['finished']}</div></div>
<div class="chips">{chips}</div>
<h2>Findings</h2><div class="findings"><table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Location</th></tr>{rows}</table></div>
<h2>Collected information</h2>{_render_info(data['info'])}
{('<h2>Errors</h2><ul>' + errors + '</ul>') if errors else ''}
<footer>GENERATED BY TUSK · {data['finished']}</footer></div></body></html>"""

    with open(base + ".html", "w", encoding="utf-8") as fh:
        fh.write(page)
    return base + ".txt", base + ".html"
