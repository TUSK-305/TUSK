# ⚔️ TUSK — Defensive Security Toolkit

**TUSK** checks files, ZIP archives, this computer and your network for malware, keyloggers, spyware, backdoors and open ports.
Every scan ends with a clear verdict, **CLEAN**, **SUSPICIOUS** or **DANGEROUS**, and a clean text report.

Works on **Kali Linux** and **Windows 10/11** (Python 3.9+).

---

## 🗂️ Project structure
```
TUSK/
├── tusk.py              ← start here (menu + command line)
├── core/                ← results, reports, admin rights
├── scanners/            ← file, monitor, port, network + full-scan modules
├── reports/             ← report.txt / report.html (auto-deleted after each scan)
│   └── saved/           ← only the reports you chose to keep
├── install.sh / install.bat / TUSK.bat
└── requirements.txt
```

## 🔍 Menu

| # | Option | What it does |
|---|--------|--------------|
| 1 | 📦 **File / ZIP check** | Tells you if a file is dangerous. For **ZIP / TAR / 7z** it first shows the **size now, the size after extracting, the compression ratio, the number of files, any programs/scripts or password-protected files inside, and whether there is enough free disk space**. Then it lists **every file inside with its own verdict**. It detects keyloggers, reverse shells, programs that open ports or turn off the firewall, stealers, ransomware, injection, encoded PowerShell, Office macros, PDF exploits, EXE-as-PDF, double extensions, Zip-Slip and zip bombs. |
| 2 | 👁️ **Live monitor** | **Watches your PC in real time** and alerts (with a beep) on any new open port, outbound connection or process. **Every file that lands in Downloads/Desktop is scanned automatically**. Ctrl+C stops it and gives a report. |
| 3 | 🔌 **Port scan** | Fast TCP scan (top ports, all 65535 or your list) with banners. It flags backdoor ports (4444, 31337…), SMB, RDP, Telnet, Docker, Redis… |
| 4 | 📡 **Network scan** | Finds **every device on your Wi-Fi/LAN** (router, phones, PCs, cameras, printers) with its IP, MAC, type and open ports, and warns about risky ones. |
| 5 | ⚡ **Full scan** | In **one** report: processes, listening ports, keyloggers/spying, autostart, firewall/AV, a sweep of the folders malware hides in, and all 65535 local ports. |
| 6 | 📁 **Saved reports** | Reports you chose to keep. |

Risk score: **0–19 CLEAN · 20–49 SUSPICIOUS · 50+ DANGEROUS**.

### 📄 Reports (no pile-up)
Each scan writes **`reports/report.txt`** in the same style as `monitor.sh`: `=====` sections, then findings, collected information and system info (uptime, RAM, disks, users). It also writes `report.html` and `report.json`.
After reading, press **Enter**: TUSK **deletes the report and returns to the menu**. Press **`o`** to open the HTML report, or **`k`** to keep a copy in `reports/saved/`.

---

## 🐉 Kali Linux
```bash
git clone https://github.com/TUSK-305/TUSK.git
cd TUSK
chmod +x install.sh && ./install.sh
sudo tusk
```
Update later with `cd TUSK && git pull`.

## 🪟 Windows
1. Install Python 3 from python.org and tick **"Add Python to PATH"**.
2. Download this repo (**Code → Download ZIP**) and extract it.
3. Double-click **`install.bat`** (once).
4. Double-click **`TUSK.bat`**. It asks for Administrator rights so it can see everything.

## ⌨️ Command line
```bash
sudo tusk file ~/Downloads/game.zip
sudo tusk monitor         # Ctrl+C to stop
sudo tusk ports 192.168.1.20 --ports all --i-own-this
sudo tusk network
sudo tusk full
```
On Windows, use `py tusk.py …` inside the TUSK folder.
Exit codes are `0` clean, `1` suspicious and `2` dangerous. Optional: `VT_API_KEY=<key>` adds VirusTotal hash lookups.

## ⚠️ Notes
* TUSK uses heuristics. A finding means something **looks like** a known attack technique, so review the report. Brand-new malware can still hide.
* Scan only machines and networks **you own or are allowed to test**.

— *Build · Break · Secure* — **TUSK**
