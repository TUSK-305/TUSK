"""Heuristic signatures used by the file and website scanners.

Each rule: (compiled_regex, severity, category, title)
Regexes run on raw bytes (case-insensitive) so they work on scripts,
documents and compiled binaries (import tables keep API names as text).
"""
from __future__ import annotations

import re

R = lambda p: re.compile(p.encode() if isinstance(p, str) else p, re.IGNORECASE | re.DOTALL)  # noqa: E731

# ---------------------------------------------------------------- files
FILE_RULES = [
    # --- test string --------------------------------------------------
    (R(r"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*"),
     "critical", "Test signature", "EICAR antivirus test file"),

    # --- keyloggers ---------------------------------------------------
    (R(r"GetAsyncKeyState"), "high", "Keylogger", "Reads keyboard state (GetAsyncKeyState)"),
    (R(r"SetWindowsHookEx[AW]?"), "high", "Keylogger", "Installs a system hook (SetWindowsHookEx)"),
    (R(r"WH_KEYBOARD_LL|\b0x0*0D\b.{0,40}SetWindowsHook"), "critical", "Keylogger", "Low-level keyboard hook (WH_KEYBOARD_LL)"),
    (R(r"GetKeyboardState|GetKeyState\b|MapVirtualKey"), "medium", "Keylogger", "Keyboard state APIs"),
    (R(r"pynput\.keyboard|from\s+pynput\s+import\s+keyboard"), "high", "Keylogger", "Python keyboard listener (pynput)"),
    (R(r"keyboard\.(on_press|hook|on_release|record)\b"), "high", "Keylogger", "Python 'keyboard' hook"),
    (R(r"/dev/input/event\d|/dev/input/by-id"), "high", "Keylogger", "Reads raw Linux input devices"),
    (R(r"\bxinput\s+(test|--test)|\blogkeys\b|\bxspy\b"), "high", "Keylogger", "Linux key capture tool usage"),
    (R(r"document\.(addEventListener|onkeypress|onkeydown)\s*[\(=].{0,200}(fetch|XMLHttpRequest|sendBeacon|\.src\s*=)"),
     "high", "Keylogger", "JavaScript keystroke capture with exfiltration"),

    # --- screen / clipboard / mic spying -----------------------------
    (R(r"BitBlt|GetDC\(|ImageGrab\.grab|pyautogui\.screenshot|mss\(\)"), "medium", "Spyware", "Screen capture capability"),
    (R(r"GetClipboardData|OpenClipboard|pyperclip\.paste|win32clipboard"), "medium", "Spyware", "Clipboard access"),
    (R(r"waveInOpen|pyaudio|sounddevice\.rec|cv2\.VideoCapture\(0"), "medium", "Spyware", "Microphone / webcam capture"),

    # --- remote access / reverse shells -------------------------------
    (R(r"/dev/tcp/[\w.\-]+/\d+"), "critical", "Reverse shell", "Bash /dev/tcp reverse shell"),
    (R(r"\b(nc|ncat|netcat)\b[^\n]{0,40}\s-(e|c)\s"), "critical", "Reverse shell", "Netcat executing a shell (-e/-c)"),
    (R(r"socket\.socket\(.{0,300}(subprocess|os\.dup2|pty\.spawn)"), "critical", "Reverse shell", "Python socket + shell redirection"),
    (R(r"os\.dup2\(\s*\w+\.fileno\(\)"), "high", "Reverse shell", "Socket bound to stdin/stdout (os.dup2)"),
    (R(r"New-Object\s+System\.Net\.Sockets\.TCPClient"), "high", "Reverse shell", "PowerShell raw TCP client"),
    (R(r"meterpreter|metasploit|msfvenom|ReflectiveLoader"), "critical", "Remote access", "Metasploit / Meterpreter artefacts"),
    (R(r"cobaltstrike|beacon\.dll|%%IMPORT%%"), "critical", "Remote access", "Cobalt Strike artefacts"),
    (R(r"\b(njrat|darkcomet|quasar|asyncrat|remcos|nanocore)\b"), "critical", "Remote access", "Known RAT family name"),

    # --- opening ports / listeners -----------------------------------
    (R(r"\.bind\(\s*\(\s*['\"](0\.0\.0\.0|)['\"]\s*,\s*\d+"), "high", "Network", "Opens a listening port on all interfaces"),
    (R(r"\.listen\(\s*\d*\s*\)"), "medium", "Network", "Listens for incoming connections"),
    (R(r"netsh\s+(advfirewall|firewall)\s+.*(add|set)\s+(rule|allowedprogram|opmode)"), "high", "Network", "Modifies Windows firewall"),
    (R(r"Set-NetFirewallProfile.*-Enabled\s+False|ufw\s+disable|iptables\s+-F"), "critical", "Network", "Disables firewall"),
    (R(r"netsh\s+interface\s+portproxy"), "high", "Network", "Port forwarding via netsh portproxy"),
    (R(r"\b(4444|1337|31337|6666|6667|12345|54321)\b.{0,40}(connect|bind|socket|port)"), "medium", "Network", "Classic backdoor port number"),

    # --- downloaders / droppers --------------------------------------
    (R(r"URLDownloadToFile|InternetOpenUrl|WinHttpOpen"), "medium", "Downloader", "Downloads files from the internet (WinAPI)"),
    (R(r"(Invoke-WebRequest|iwr|wget|curl)\b.{0,120}\|\s*(iex|Invoke-Expression|sh|bash)\b"), "critical", "Downloader", "Download-and-execute one-liner"),
    (R(r"DownloadString\(|DownloadFile\(|Net\.WebClient"), "high", "Downloader", "PowerShell WebClient download"),
    (R(r"certutil(\.exe)?\s+.*-urlcache"), "high", "Downloader", "certutil used as downloader (LOLBin)"),
    (R(r"bitsadmin\s+/transfer"), "high", "Downloader", "bitsadmin used as downloader (LOLBin)"),
    (R(r"mshta(\.exe)?\s+(http|vbscript|javascript)"), "high", "Downloader", "mshta remote script execution"),
    (R(r"regsvr32.{0,40}/i:http"), "high", "Downloader", "regsvr32 'Squiblydoo' execution"),

    # --- code injection ----------------------------------------------
    (R(r"VirtualAllocEx"), "high", "Injection", "Allocates memory in another process"),
    (R(r"WriteProcessMemory"), "high", "Injection", "Writes into another process"),
    (R(r"CreateRemoteThread|NtCreateThreadEx|QueueUserAPC"), "high", "Injection", "Starts code inside another process"),
    (R(r"SetThreadContext|NtUnmapViewOfSection|ZwUnmapViewOfSection"), "critical", "Injection", "Process hollowing APIs"),
    (R(r"ctypes\.windll\.kernel32\.(VirtualAlloc|RtlMoveMemory|CreateThread)"), "critical", "Injection", "Python shellcode loader (ctypes)"),

    # --- obfuscation / execution -------------------------------------
    (R(r"powershell(\.exe)?[^\n]{0,60}\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"), "critical", "Obfuscation", "PowerShell encoded command"),
    (R(r"-(w|windowstyle)\s+hidden"), "medium", "Obfuscation", "Hidden window execution"),
    (R(r"-(ep|executionpolicy)\s+bypass"), "medium", "Obfuscation", "Execution policy bypass"),
    (R(r"exec\(\s*(base64\.b64decode|zlib\.decompress|marshal\.loads|codecs\.decode)"), "critical", "Obfuscation", "Python exec of decoded payload"),
    (R(r"eval\(\s*(base64|atob|unescape|String\.fromCharCode|gzinflate|str_rot13)"), "high", "Obfuscation", "eval() of decoded data"),
    (R(r"FromBase64String\("), "medium", "Obfuscation", "Base64 decoding (.NET/PowerShell)"),
    (R(r"[A-Za-z0-9+/]{400,}={0,2}"), "low", "Obfuscation", "Very long base64 blob"),
    (R(r"(\\x[0-9a-f]{2}){60,}"), "high", "Obfuscation", "Embedded hex shellcode"),
    (R(r"WScript\.Shell|Shell\.Application|CreateObject\(\"Wscript"), "medium", "Execution", "Windows Script Host shell object"),
    (R(r"AutoOpen|Document_Open|Workbook_Open|Auto_Open"), "high", "Macro", "Office macro auto-run"),
    (R(r"vbaProject\.bin"), "medium", "Macro", "Contains VBA macros"),

    # --- persistence -------------------------------------------------
    (R(r"Software\\\\?Microsoft\\\\?Windows\\\\?CurrentVersion\\\\?Run"), "high", "Persistence", "Registry Run key (autostart)"),
    (R(r"schtasks(\.exe)?\s+/create"), "high", "Persistence", "Creates a scheduled task"),
    (R(r"Start Menu\\\\?Programs\\\\?Startup|shell:startup"), "high", "Persistence", "Startup folder autostart"),
    (R(r"crontab\s+-|/etc/cron\.|@reboot"), "medium", "Persistence", "Cron persistence"),
    (R(r"systemctl\s+enable|/etc/systemd/system/.*\.service"), "medium", "Persistence", "systemd service persistence"),
    (R(r">>\s*~?/?(\.bashrc|\.profile|\.zshrc)"), "high", "Persistence", "Appends to shell startup file"),
    (R(r"\.ssh/authorized_keys"), "high", "Persistence", "Modifies SSH authorized_keys"),

    # --- credential theft --------------------------------------------
    (R(r"Login Data|Web Data|Local State.{0,40}encrypted_key"), "critical", "Stealer", "Reads saved browser passwords"),
    (R(r"CryptUnprotectData"), "high", "Stealer", "Decrypts protected Windows secrets (DPAPI)"),
    (R(r"\\Cookies|cookies\.sqlite|logins\.json|key4\.db"), "high", "Stealer", "Accesses browser cookies/credentials"),
    (R(r"discord(app)?\.com/api/webhooks/"), "high", "Stealer", "Discord webhook exfiltration"),
    (R(r"api\.telegram\.org/bot"), "medium", "Stealer", "Telegram bot exfiltration channel"),
    (R(r"Local Storage\\\\?leveldb|discord\\\\?Local Storage"), "critical", "Stealer", "Discord token grabbing"),
    (R(r"wallet\.dat|Exodus|Electrum|MetaMask"), "high", "Stealer", "Crypto wallet targeting"),
    (R(r"mimikatz|sekurlsa|lsass\.dmp|procdump.{0,30}lsass"), "critical", "Stealer", "Credential dumping (mimikatz/LSASS)"),
    (R(r"/etc/shadow"), "medium", "Stealer", "Reads /etc/shadow"),

    # --- destructive / ransomware ------------------------------------
    (R(r"vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete"), "critical", "Ransomware", "Deletes shadow copies"),
    (R(r"bcdedit.{0,40}recoveryenabled\s+no"), "critical", "Ransomware", "Disables Windows recovery"),
    (R(r"your files (have been|are) encrypted|bitcoin.{0,60}(decrypt|ransom)"), "critical", "Ransomware", "Ransom note text"),
    (R(r"\brm\s+-rf\s+(/|~|\$HOME)(\s|$)"), "critical", "Destructive", "Recursive delete of root/home"),
    (R(r"Fernet\(.{0,200}(os\.walk|glob)"), "high", "Ransomware", "Bulk file encryption pattern"),

    # --- anti-analysis / evasion -------------------------------------
    (R(r"IsDebuggerPresent|CheckRemoteDebuggerPresent"), "medium", "Evasion", "Anti-debugging checks"),
    (R(r"VBOX|VirtualBox|vmware|SbieDll\.dll|qemu"), "low", "Evasion", "Virtual machine / sandbox detection strings"),
    (R(r"Set-MpPreference\s+-Disable|DisableRealtimeMonitoring"), "critical", "Evasion", "Disables Microsoft Defender"),
    (R(r"Add-MpPreference\s+-ExclusionPath"), "critical", "Evasion", "Adds Defender exclusion"),
    (R(r"AmsiScanBuffer|amsiInitFailed"), "critical", "Evasion", "AMSI bypass"),

    # --- crypto mining -----------------------------------------------
    (R(r"stratum\+tcp://|xmrig|coinhive|cryptonight|minexmr"), "high", "Miner", "Cryptocurrency miner"),
]

DANGEROUS_EXT = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".ps1", ".psm1", ".hta", ".msi", ".msp", ".dll", ".cpl", ".jar", ".lnk", ".reg", ".iso", ".img",
    ".vhd", ".vhdx", ".apk", ".sh", ".elf", ".bin", ".run", ".appimage", ".deb", ".rpm", ".docm",
    ".xlsm", ".pptm", ".dotm", ".xlam", ".one", ".chm", ".scf", ".url", ".library-ms", ".msix", ".appx",
    ".py", ".pyw", ".pl", ".php",
}
ARCHIVE_EXT = {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".tar", ".gz",
               ".tgz", ".bz2", ".xz", ".7z", ".rar"}


# ---------------------------------------------------------------- speed-up
def _literals(pattern: str) -> list[str] | None:
    """Return lowercase literals of which at least one MUST appear for the pattern to match,
    or None if that can't be determined (then the regex always runs)."""
    branches, depth, cur = [], 0, ""
    i = 0
    while i < len(pattern):          # split on top-level '|'
        c = pattern[i]
        if c == "\\":
            cur += pattern[i:i + 2]
            i += 2
            continue
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        if c == "|" and depth == 0:
            branches.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    branches.append(cur)
    out = []
    for br in branches:
        best, run, depth, i = "", "", 0, 0
        while i < len(br):
            c = br[i]
            if c == "\\" and i + 1 < len(br):
                nxt = br[i + 1]
                if depth == 0 and nxt in ".\\/()[]{}?*+|$^-'\"!@%:=<>,_ ":
                    run += nxt
                else:
                    best, run = max(best, run, key=len), ""
                i += 2
                continue
            if c in "([":
                depth += 1
                best, run = max(best, run, key=len), ""
            elif c in ")]":
                depth -= 1
                best, run = max(best, run, key=len), ""
            elif depth == 0 and c in "?*{":
                run = run[:-1]
                best, run = max(best, run, key=len), ""
                if c == "{":
                    while i < len(br) and br[i] != "}":
                        i += 1
            elif depth == 0 and c in "+.^$":
                best, run = max(best, run, key=len), ""
            elif depth == 0:
                run += c
            i += 1
        best = max(best, run, key=len)
        if len(best) < 3:
            return None
        out.append(best.lower())
    return out


FILE_PREFILTER = [_literals(rx.pattern.decode()) for rx, *_ in FILE_RULES]
