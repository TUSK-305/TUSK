#!/usr/bin/env python3
"""
TUSK — defensive security toolkit (Windows + Kali Linux)

Interactive:   python tusk.py
Command line:  python tusk.py file    <file | zip | folder>
               python tusk.py monitor                     # live monitoring (Ctrl+C to stop)
               python tusk.py ports   <host> [--ports top|all|1-1024,3389] [--i-own-this]
               python tusk.py network [--subnet 192.168.1.0/24]
               python tusk.py full                        # system + file sweep + local ports
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
if os.name == "nt":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.prompt import Prompt, Confirm
    from rich.table import Table
    from rich.text import Text
    from rich import box
except ImportError:
    print("[!] Missing dependency. Run:  pip install -r requirements.txt")
    sys.exit(1)

from core import report
from core.findings import ScanResult
from core.privileges import is_admin, relaunch_as_admin, privilege_label, IS_WINDOWS

VERSION = "1.0.0"
console = Console(highlight=False)
SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "bold yellow",
             "low": "cyan", "info": "grey62"}
VERDICT_STYLE = {"CLEAN": "bold green", "SUSPICIOUS": "bold yellow", "DANGEROUS": "bold red"}

LOGO = [
    "████████╗██╗   ██╗███████╗██╗  ██╗",
    "╚══██╔══╝██║   ██║██╔════╝██║ ██╔╝",
    "   ██║   ██║   ██║███████╗█████╔╝ ",
    "   ██║   ██║   ██║╚════██║██╔═██╗ ",
    "   ██║   ╚██████╔╝███████║██║  ██╗",
    "   ╚═╝    ╚═════╝ ╚══════╝╚═╝  ╚═╝",
]
SILVER = ["#5f5f5f", "#8a8a8a", "#c0c0c0", "#ffffff", "#c0c0c0", "#8a8a8a"]


def banner() -> None:
    console.clear()
    art = Text()
    for i, line in enumerate(LOGO):
        art.append(line + "\n", style=f"bold {SILVER[i % len(SILVER)]}")
    art.append("\n   BUILD · BREAK · SECURE", style="grey70")
    art.append("   ·   305 is the best", style="grey42")
    art.append(f"     v{VERSION}\n", style="grey42")
    priv = privilege_label()
    pstyle = "bold green" if is_admin() else "bold yellow"
    art.append("   Privileges: ", style="grey50")
    art.append(priv, style=pstyle)
    art.append(f"   ·   OS: {'Windows' if IS_WINDOWS else 'Linux'}", style="grey50")
    console.print(Panel(art, box=box.HEAVY, border_style="grey50", padding=(1, 4)))


def show_result(result: ScanResult, open_html: bool = True) -> None:
    v = result.verdict
    head = Text()
    head.append(f" {v} ", style=VERDICT_STYLE[v] + " reverse")
    head.append(f"   Risk score: {result.score}/100", style="bold")
    head.append(f"   ·   {len(result.findings)} findings", style="grey62")
    console.print(Panel(head, title=f"[bold]TUSK · {result.scan_type.upper()} REPORT[/]",
                        subtitle=result.target[:80], border_style=VERDICT_STYLE[v].split()[-1]))

    # facts
    facts = Table(box=box.SIMPLE_HEAVY, show_header=False, pad_edge=False)
    facts.add_column(style="grey62", no_wrap=True)
    facts.add_column(overflow="fold")
    for k, val in result.info.items():
        if k in ("devices", "archive_contents", "files", "archive"):
            continue
        if isinstance(val, (list, dict)):
            if k in ("open_ports",) and val:
                val = ", ".join(f"{p['port']}/{p['service']}" for p in val)
            elif k == "listening_ports" and val:
                val = ", ".join(f"{r['address']} ({r['process']})" for r in val[:25]) + (" …" if len(val) > 25 else "")
            elif isinstance(val, list) and all(isinstance(x, str) for x in val) and len(", ".join(val)) <= 160:
                val = ", ".join(val) or "-"
            else:
                val = f"{len(val)} item(s) – see report" if len(str(val)) > 160 else str(val)
        facts.add_row(k.replace("_", " "), str(val))
    console.print(Panel(facts, title="Collected information", border_style="grey35"))

    if result.info.get("devices"):
        dt = Table(box=box.ROUNDED, border_style="grey35", header_style="bold grey85", expand=True,
                   title="[bold]Devices on your network[/]")
        for col in ("IP", "Device", "Hostname", "MAC", "Open ports"):
            dt.add_column(col, overflow="fold")
        risky_ips = {f.location.split(":")[0] for f in result.findings if f.severity in ("critical", "high", "medium")}
        for d in result.info["devices"]:
            style = "bold red" if d["ip"] in risky_ips else ""
            dt.add_row(Text(d["ip"], style=style), d["device"], d["hostname"], d["mac"], d["open_ports"])
        console.print(dt)

    arch = result.info.get("archive")
    if arch:
        g = Table(box=None, show_header=False, padding=(0, 2))
        g.add_column(style="grey62", no_wrap=True)
        g.add_column(style="bold")
        labels = [("format", "Format"), ("archive_size", "Size now (compressed)"),
                  ("extracted_size", "Size after extracting"), ("compression_ratio", "Compression ratio"),
                  ("files_inside", "Files inside"), ("executables_or_scripts", "Programs / scripts inside"),
                  ("password_protected", "Password-protected files"), ("free_space_here", "Free space on this disk"),
                  ("fits_on_disk", "Enough space to extract?"), ("file_types", "File types")]
        for key, label in labels:
            val = arch.get(key)
            if key == "fits_on_disk":
                val = "[green]yes[/]" if val else "[red]NO[/]" if val is False else "unknown"
            elif key in ("executables_or_scripts", "password_protected") and val:
                val = f"[yellow]{val}[/]"
            g.add_row(label, str(val))
        console.print(Panel(g, title="[bold]📦 Archive summary (before extracting)[/]", border_style="grey50"))

    if result.info.get("archive_contents"):
        at = Table(box=box.ROUNDED, border_style="grey35", header_style="bold grey85", expand=True,
                   title="[bold]What's inside the archive[/]")
        for col, kw in (("File", {"overflow": "fold"}), ("Size", {"justify": "right", "no_wrap": True}),
                        ("Type", {"no_wrap": True}), ("Runs code?", {"no_wrap": True}), ("Verdict", {"no_wrap": True})):
            at.add_column(col, **kw)
        vstyle = {"DANGEROUS": "bold red", "SUSPICIOUS": "bold yellow", "CLEAN": "green"}
        entries = result.info["archive_contents"]
        for e in entries[:80]:
            v = e.get("verdict", "-")
            at.add_row(e["name"], e["size_h"], e["type"], "⚠ yes" if e["runs_code"] else "no",
                       Text(v, style=vstyle.get(v, "yellow")))
        console.print(at)
        if len(entries) > 80:
            console.print(f"[grey50]… {len(entries) - 80} more files in the report[/]")

    if result.findings:
        t = Table(box=box.ROUNDED, border_style="grey35", header_style="bold grey85", expand=True)
        t.add_column("Severity", no_wrap=True)
        t.add_column("Category", style="grey70", no_wrap=True)
        t.add_column("Finding", overflow="fold")
        t.add_column("Location", style="grey50", overflow="fold", max_width=48)
        for f in result.findings[:120]:
            t.add_row(Text(f" {f.severity.upper()} ", style=SEV_STYLE[f.severity]), f.category,
                      f"[bold]{f.title}[/]" + (f"\n[grey58]{f.detail[:220]}[/]" if f.detail else ""), f.location)
        console.print(t)
        if len(result.findings) > 120:
            console.print(f"[grey50]… {len(result.findings) - 120} more in the HTML report[/]")
    else:
        console.print(Panel("[bold green]✔ No threats found[/]", border_style="green"))

    if result.errors:
        console.print(f"[grey50]{len(result.errors)} item(s) could not be checked (see report).[/]")

    txt_path, html_path = report.save(result)
    console.print("\n[bold]Report:[/] [cyan]reports/report.txt[/]  ·  [cyan]reports/report.html[/]")
    if v == "DANGEROUS":
        console.print(Panel("[bold red]⚠  WARNING: This target shows strong signs of being malicious.\n"
                            "Do not open, run or enter any information until you have reviewed the report.[/]",
                            border_style="red"))
    if open_html:
        try:
            open_in_browser(html_path)
        except Exception:
            pass


def open_in_browser(path: str) -> None:
    """Open a report in the browser. Under sudo it opens as the normal user
    (Firefox/Chromium refuse to run as root on Kali)."""
    import subprocess
    path = os.path.abspath(path)
    try:
        if IS_WINDOWS:
            os.startfile(path)  # type: ignore[attr-defined]
            return
        user = os.environ.get("SUDO_USER")
        if user and os.geteuid() == 0:
            subprocess.Popen(["sudo", "-u", user, "xdg-open", path],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        try:
            import webbrowser
            webbrowser.open("file://" + path)
        except ImportError:
            subprocess.Popen(["xdg-open", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        console.print(f"[grey50]Open it manually: {path}[/]")


# ---------------------------------------------------------------- scans
def run_file(path: str, open_html=True) -> ScanResult:
    from scanners.file_scanner import FileScanner
    with console.status("[bold]Scanning files…", spinner="dots12") as st:
        res = FileScanner(progress=lambda m: st.update(f"[bold]File scan[/] · [grey62]{m[-90:]}[/]")).scan(path)
    show_result(res, open_html)
    return res


def run_monitor(open_html=True) -> ScanResult:
    from scanners.monitor import LiveMonitor
    from rich.live import Live
    events: list = []

    def render():
        t = Table(box=box.ROUNDED, border_style="grey35", expand=True, header_style="bold grey85",
                  title="[bold]TUSK · LIVE MONITOR[/]  [grey50](Ctrl+C to stop)[/]")
        t.add_column("Time", no_wrap=True, style="grey58")
        t.add_column("Severity", no_wrap=True)
        t.add_column("Event", overflow="fold")
        for ts, sev, cat, title, detail in events[-18:]:
            t.add_row(ts, Text(f" {sev.upper()} ", style=SEV_STYLE[sev]),
                      f"[bold]{title}[/]" + (f"\n[grey58]{detail[:160]}[/]" if detail else ""))
        return t

    with Live(render(), console=console, refresh_per_second=4) as live:
        def on_event(sev, cat, title, detail):
            import time as _t
            events.append((_t.strftime("%H:%M:%S"), sev, cat, title, detail))
            live.update(render())
            if sev in ("critical", "high"):
                console.bell()
        res = LiveMonitor(on_event).run()
    console.print("[grey50]Monitoring stopped.[/]")
    show_result(res, open_html)
    return res


def run_ports(host: str, ports: str = "top", authorized: bool = False, open_html=True) -> ScanResult | None:
    from scanners.port_scanner import PortScanner, is_private_target
    if not authorized and not is_private_target(host):
        console.print("[yellow]Port-scanning machines you don't own can be illegal.[/]")
        if not Confirm.ask(f"Do you own [bold]{host}[/] or have written permission to scan it?", default=False):
            console.print("[red]Scan cancelled.[/]")
            return None
    from rich.progress import Progress, BarColumn, TextColumn, TimeRemainingColumn
    with Progress(TextColumn("[bold]Port scan"), BarColumn(bar_width=None, complete_style="white"),
                  TextColumn("{task.completed}/{task.total}"), TimeRemainingColumn(), console=console) as prog:
        task = prog.add_task("ports", total=1)
        def cb(done, total):
            prog.update(task, completed=done, total=total)
        res = PortScanner(progress=cb).scan(host, ports)
    show_result(res, open_html)
    return res


def run_network(subnet: str | None = None, authorized: bool = False, open_html=True) -> ScanResult | None:
    from scanners.network_scanner import NetworkScanner, local_networks
    nets = [str(n) for _, n, _ in local_networks()]
    target = subnet or ", ".join(nets) or "?"
    if not authorized:
        console.print(f"Network to scan: [bold]{target}[/]")
        if not Confirm.ask("Is this your own network (home / lab) or one you are allowed to scan?", default=True):
            console.print("[red]Scan cancelled.[/]")
            return None
    with console.status("[bold]Scanning network…", spinner="dots12") as st:
        res = NetworkScanner(progress=lambda m: st.update(f"[bold]Network scan[/] · [grey62]{m}[/]")).scan(subnet)
    show_result(res, open_html)
    return res


def run_full(open_html=True) -> ScanResult:
    """System scan + quick deep file scan + every local port, merged into ONE report."""
    from scanners.system_scanner import SystemScanner
    from scanners.port_scanner import PortScanner
    from scanners.deep_scanner import DeepScanner
    with console.status("[bold]Full scan…", spinner="dots12") as st:
        sysres = SystemScanner(progress=lambda m: st.update(f"[bold]Full scan 1/3[/] · [grey62]{m}[/]")).scan()
        deepres = DeepScanner("quick", progress=lambda n, c: st.update(f"[bold]Full scan 2/3[/] · {n} files · [grey62]{c[-70:]}[/]")).scan()
        portres = PortScanner(progress=lambda d, t: st.update(f"[bold]Full scan 3/3[/] · [grey62]ports {d}/{t}[/]")).scan("127.0.0.1", "all")
    full = ScanResult("full", sysres.target)
    full.started = sysres.started
    full.info = {**sysres.info, "files_scanned": deepres.info.get("files_scanned"),
                 "local_open_ports": portres.info.get("open_ports", [])}
    for f in sysres.findings + deepres.findings + portres.findings:
        full.add(f.severity, f.category, f.title, f.detail, f.location)
    full.errors = sysres.errors + deepres.errors[:50] + portres.errors
    full.finish()
    show_result(full, open_html)
    return full


# ---------------------------------------------------------------- menu
def ask_required(label: str) -> str:
    while True:
        value = Prompt.ask(label).strip()
        if value:
            return value
        console.print("[yellow]Please type a value (or press Ctrl+C to go back).[/]")


def menu() -> None:
    report.cleanup()  # start fresh, like monitor.sh does with rm -f backup/*
    while True:
        banner()
        t = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
        t.add_column(style="bold white", justify="right")
        t.add_column(style="bold")
        t.add_column(style="grey58")
        rows = [
            ("1", "📦  File / ZIP check", "Is this file dangerous? ZIP: size before/after extracting + every file inside"),
            ("2", "👁️   Live monitor", "Real-time alerts: new ports, connections, processes, downloads"),
            ("3", "🔌  Port scan", "Open ports, services, banners, backdoor ports on a host"),
            ("4", "📡  Network scan", "Every device on your Wi-Fi/LAN and its open ports"),
            ("5", "⚡  Full scan", "System + quick file sweep + all 65535 local ports"),
            ("6", "📁  Saved reports", "Reports you chose to keep"),
            ("0", "Exit", ""),
        ]
        for r in rows:
            t.add_row(*r)
        console.print(Panel(t, title="[bold]Choose scan type[/]", border_style="grey50"))
        choice = Prompt.ask("[bold]TUSK[/] ›", choices=[str(i) for i in range(7)], show_choices=True)
        result = None
        try:
            if choice == "0":
                console.print("[grey50]Stay safe. — TUSK[/]")
                return
            if choice == "1":
                path = ask_required("Path to file, ZIP or folder").strip('"').strip("'")
                result = run_file(path, open_html=False)
            elif choice == "2":
                result = run_monitor(open_html=False)
            elif choice == "3":
                host = Prompt.ask("Target host / IP", default="127.0.0.1")
                ports = Prompt.ask("Ports [grey50](top / all / 1-1024,3389)[/]", default="top")
                result = run_ports(host, ports, open_html=False)
            elif choice == "4":
                result = run_network(open_html=False)
            elif choice == "5":
                result = run_full(open_html=False)
            elif choice == "6":
                os.makedirs(report.SAVED_DIR, exist_ok=True)
                saved = sorted(os.listdir(report.SAVED_DIR))
                console.print(f"[bold]{len(saved)} saved file(s) in[/] [cyan]{report.SAVED_DIR}[/]")
                for name in saved[-30:]:
                    console.print(f"  • {name}")
        except KeyboardInterrupt:
            console.print("\n[yellow]Scan interrupted.[/]")
        after_scan(result)


def after_scan(result) -> None:
    """Show the report, then wipe it so reports never pile up (like monitor.sh)."""
    if result is None:
        Prompt.ask("\n[grey50]Press Enter to return to the menu[/]", default="", show_default=False)
        return
    while True:
        console.print("\n[bold]What next?[/]  [white]Enter[/] = delete report & back to menu   "
                      "[white]o[/] = open HTML report   [white]k[/] = keep a copy")
        ans = Prompt.ask("›", default="", show_default=False).strip().lower()
        if ans == "o":
            open_in_browser(os.path.join(report.REPORT_DIR, "report.html"))
            continue
        if ans == "k" and isinstance(result, ScanResult):
            path = report.keep_copy(result)
            console.print(f"[green]Saved copy:[/] {path}")
        break
    n = report.cleanup()
    console.print(f"[grey50]🧹 Cleaned {n} report file(s). Returning to menu…[/]")


def ensure_privileges(no_elevate: bool) -> None:
    if is_admin() or no_elevate:
        return
    console.print(Panel("[bold yellow]TUSK needs Administrator/root rights[/] to see every process, port and "
                        "autostart location.", border_style="yellow"))
    if Confirm.ask("Restart TUSK with admin rights now?", default=True):
        os.environ["TUSK_ELEVATED"] = "1"
        if relaunch_as_admin():
            sys.exit(0)
        console.print("[red]Could not elevate – continuing with limited rights.[/]")


def main() -> None:
    ap = argparse.ArgumentParser(prog="tusk", description="TUSK – defensive security toolkit")
    ap.add_argument("--no-elevate", action="store_true", help="don't ask for admin/root")
    ap.add_argument("--no-open", action="store_true", help="don't open the HTML report automatically")
    sub = ap.add_subparsers(dest="cmd")
    f = sub.add_parser("file", help="scan a file, archive or folder")
    f.add_argument("path")
    p = sub.add_parser("ports", help="scan ports of a host")
    p.add_argument("host")
    p.add_argument("--ports", default="top")
    p.add_argument("--i-own-this", action="store_true", help="confirm you are authorised to scan the host")
    n = sub.add_parser("network", help="find devices on your LAN and check their ports")
    n.add_argument("--subnet", help="e.g. 192.168.1.0/24 (default: auto-detect)")
    n.add_argument("--i-own-this", action="store_true")
    sub.add_parser("monitor", help="live monitoring (Ctrl+C to stop)")
    sub.add_parser("full", help="system scan + all local ports")
    args = ap.parse_args()

    if os.environ.get("TUSK_ELEVATED") != "1":
        ensure_privileges(args.no_elevate or args.cmd in ("file", "ports", "network"))
    open_html = not args.no_open
    if args.cmd is None:
        menu()
        return
    banner()
    if args.cmd == "monitor":
        res = run_monitor(open_html)
    elif args.cmd == "file":
        res = run_file(args.path, open_html)
    elif args.cmd == "ports":
        res = run_ports(args.host, args.ports, args.i_own_this, open_html)
    elif args.cmd == "network":
        res = run_network(args.subnet, args.i_own_this, open_html)
    else:
        res = run_full(open_html)
    sys.exit(2 if res and res.verdict == "DANGEROUS" else 1 if res and res.verdict == "SUSPICIOUS" else 0)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[grey50]Bye.[/]")
