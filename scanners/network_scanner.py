"""TUSK network scanner: finds every device on your local network and checks
which ports are open on each one (router, phones, PCs, cameras, printers…)."""
from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

import psutil

from core.findings import ScanResult
from .port_scanner import PortScanner, RISKY, SERVICES

IS_WIN = platform.system() == "Windows"
PROBE_PORTS = [80, 443, 445, 139, 135, 22, 3389, 8080, 53, 554, 62078, 5555, 9100, 631, 23, 21, 8443, 1900, 5000]


def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=15, errors="replace").stdout
    except Exception:
        return ""


def local_networks() -> list[tuple[str, ipaddress.IPv4Network, str]]:
    """(interface, network, my_ip) for every active IPv4 interface. Large networks are cut to /24."""
    nets = []
    stats = psutil.net_if_stats()
    for iface, addrs in psutil.net_if_addrs().items():
        if iface in stats and not stats[iface].isup:
            continue
        for a in addrs:
            if a.family != socket.AF_INET or not a.netmask:
                continue
            ip = ipaddress.ip_address(a.address)
            if ip.is_loopback or ip.is_link_local:
                continue
            net = ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False)
            if net.prefixlen < 24:
                net = ipaddress.ip_network(f"{a.address}/24", strict=False)
            if net.prefixlen >= 31:
                continue
            nets.append((iface, net, a.address))
    return nets


def default_gateway() -> str:
    if IS_WIN:
        m = re.search(r"Default Gateway[ .]*:\s*([\d.]+)", _run(["ipconfig"]))
        return m.group(1) if m else ""
    try:
        for line in open("/proc/net/route"):
            f = line.split()
            if len(f) > 2 and f[1] == "00000000":
                return socket.inet_ntoa(bytes.fromhex(f[2])[::-1])
    except OSError:
        pass
    return ""


def arp_table() -> dict[str, str]:
    table = {}
    if IS_WIN:
        for ip, mac in re.findall(r"([\d.]+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})", _run(["arp", "-a"]), re.I):
            table[ip] = mac.replace("-", ":").lower()
    else:
        try:
            for line in open("/proc/net/arp").readlines()[1:]:
                f = line.split()
                if len(f) >= 4 and f[3] != "00:00:00:00:00:00":
                    table[f[0]] = f[3].lower()
        except OSError:
            for ip, mac in re.findall(r"([\d.]+) .*lladdr ([0-9a-f:]{17})", _run(["ip", "neigh"])):
                table[ip] = mac
    return table


def guess_device(ports: set[int], is_gateway: bool, hostname: str) -> str:
    h = hostname.lower()
    if is_gateway:
        return "Router / Gateway"
    if 62078 in ports or "iphone" in h or "ipad" in h:
        return "iPhone / iPad"
    if 5555 in ports or "android" in h or "galaxy" in h:
        return "Android device"
    if 554 in ports or "cam" in h:
        return "IP camera / NVR"
    if 9100 in ports or 631 in ports or "print" in h:
        return "Printer"
    if 3389 in ports or (445 in ports and 135 in ports):
        return "Windows PC"
    if 22 in ports and 445 not in ports:
        return "Linux / server"
    if "tv" in h or 8008 in ports or 8009 in ports:
        return "Smart TV / Chromecast"
    if 80 in ports or 443 in ports:
        return "Web device (IoT / NAS)"
    return "Unknown device"


class NetworkScanner:
    def __init__(self, progress=None, deep_ports: str = "top"):
        self.progress = progress or (lambda msg: None)
        self.deep_ports = deep_ports

    def _alive(self, ip: str) -> bool:
        for port in (80, 443, 445, 22, 135, 139, 62078, 8080, 554, 53):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.35)
            try:
                rc = s.connect_ex((ip, port))
                if rc == 0 or rc in (111, 10061):  # open, or actively refused = host is up
                    return True
            except OSError:
                pass
            finally:
                s.close()
        return False

    def _ping(self, ip: str) -> bool:
        cmd = ["ping", "-n", "1", "-w", "600", ip] if IS_WIN else ["ping", "-c", "1", "-W", "1", ip]
        try:
            return subprocess.run(cmd, capture_output=True, timeout=3).returncode == 0
        except Exception:
            return False

    def scan(self, network: str | None = None) -> ScanResult:
        gw = default_gateway()
        if network:
            nets = [("manual", ipaddress.ip_network(network, strict=False), "")]
        else:
            nets = local_networks()
        target = ", ".join(str(n) for _, n, _ in nets) or "no network"
        res = ScanResult("network", target)
        if not nets:
            res.errors.append("No active network interface with an IPv4 address was found.")
            return res.finish()
        res.info["networks"] = [f"{i}: {n} (this PC = {me})" for i, n, me in nets]
        res.info["gateway"] = gw or "unknown"
        my_ips = {me for _, _, me in nets}

        # ---- 1. discovery
        hosts = [str(h) for _, n, _ in nets for h in n.hosts()]
        alive: set[str] = set()
        self.progress(f"Discovering devices on {target} ({len(hosts)} addresses)…")
        with ThreadPoolExecutor(max_workers=128) as pool:
            for ip, up in zip(hosts, pool.map(lambda h: self._alive(h) or self._ping(h), hosts)):
                if up:
                    alive.add(ip)
        arp = arp_table()
        for ip in arp:  # devices that answered ARP but blocked every port (phones, etc.)
            if any(ipaddress.ip_address(ip) in n for _, n, _ in nets):
                alive.add(ip)
        alive |= {ip for ip in my_ips if ip}
        if gw:
            alive.add(gw)

        # ---- 2. port scan each device
        devices = []
        ps = PortScanner(timeout=0.5, workers=150)
        for n, ip in enumerate(sorted(alive, key=lambda x: tuple(int(p) for p in x.split("."))), 1):
            self.progress(f"Device {n}/{len(alive)}: scanning ports on {ip}")
            try:
                name = socket.gethostbyaddr(ip)[0]
            except Exception:
                name = ""
            sub = ps.scan(ip, self.deep_ports)
            open_ports = sub.info.get("open_ports", [])
            ports = {p["port"] for p in open_ports}
            kind = "This computer" if ip in my_ips else guess_device(ports, ip == gw, name)
            devices.append({
                "ip": ip, "mac": arp.get(ip, "this PC" if ip in my_ips else "?"), "hostname": name or "-",
                "device": kind, "open_ports": ", ".join(f"{p['port']}/{p['service']}" for p in open_ports) or "none",
            })
            for p in open_ports:
                port = p["port"]
                loc = f"{ip}:{port} ({kind})"
                if port in RISKY:
                    sev, why = RISKY[port]
                    if ip == gw and port in (80, 443):
                        continue
                    res.add(sev, "Network", f"{kind} {ip} has port {port} ({SERVICES.get(port, '?')}) open", why, loc)
                if ip == gw and port in (23, 21, 7547, 8080, 80) and port != 443:
                    if port == 80:
                        res.add("low", "Router", "Router admin page uses plain HTTP", "Use HTTPS admin and a strong password.", loc)
                    else:
                        res.add("medium", "Router", f"Router exposes {SERVICES.get(port, port)} on the LAN", "", loc)
            for f in sub.findings:
                if f.category in ("Backdoor", "Outdated"):
                    res.add(f.severity, f.category, f"{ip}: {f.title}", f.detail, f.location)
        res.info["devices_found"] = len(devices)
        res.info["devices"] = devices
        unknown = [d for d in devices if d["device"] == "Unknown device"]
        if unknown:
            res.add("info", "Network", f"{len(unknown)} device(s) could not be identified",
                    "Check that you recognise every device in the list.", ", ".join(d["ip"] for d in unknown)[:300])
        return res.finish()
