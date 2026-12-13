"""Admin / root detection and elevation for Windows and Linux (Kali)."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys

IS_WINDOWS = platform.system() == "Windows"


def is_admin() -> bool:
    if IS_WINDOWS:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def relaunch_as_admin() -> bool:
    """Re-launch TUSK with admin/root rights. Returns True if a new elevated
    process was started (the caller should then exit)."""
    args = [os.path.abspath(sys.argv[0])] + sys.argv[1:]
    if IS_WINDOWS:
        try:
            import ctypes
            params = " ".join(f'"{a}"' for a in args)
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
            return rc > 32  # >32 means success; user may also press "No" on UAC
        except Exception:
            return False
    sudo = shutil.which("sudo")
    if not sudo:
        return False
    # Prefer the TUSK virtualenv (created by install.sh) so root gets the same libraries.
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    venv_py = os.path.join(here, ".venv", "bin", "python")
    python = venv_py if os.path.exists(venv_py) else (shutil.which("python3") or sys.executable)
    try:
        rc = subprocess.call([sudo, "env", "TUSK_ELEVATED=1", python] + args)
        return rc == 0 or rc in (1, 2)  # 1/2 = scan verdicts, still a successful run
    except Exception:
        return False


def privilege_label() -> str:
    if is_admin():
        return "Administrator" if IS_WINDOWS else "root"
    return "Standard user"
