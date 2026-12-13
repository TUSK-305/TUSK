#!/usr/bin/env bash
# TUSK installer for Kali / Debian / Ubuntu
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
echo "[*] Installing TUSK into $DIR"
sudo apt-get update -qq && sudo apt-get install -y -qq python3 python3-venv python3-pip >/dev/null
python3 -m venv "$DIR/.venv"
"$DIR/.venv/bin/pip" install -q --upgrade pip
"$DIR/.venv/bin/pip" install -q -r "$DIR/requirements.txt"
sudo tee /usr/local/bin/tusk >/dev/null <<LAUNCH
#!/usr/bin/env bash
exec "$DIR/.venv/bin/python" "$DIR/tusk.py" "\$@"
LAUNCH
sudo chmod +x /usr/local/bin/tusk
echo "[+] Done. Run:  sudo tusk     (or just: tusk)"
