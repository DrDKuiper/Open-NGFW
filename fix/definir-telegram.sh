#!/usr/bin/env bash
# Liga as notificações no Telegram com o mesmo robô e o mesmo canal do WAF. Rode num terminal seu, como root.
# O token é digitado sem aparecer na tela; só é gravado se a mensagem de teste chegar ao canal.
set -euo pipefail
[ "$(id -u)" = 0 ] && [ -t 0 ] || { echo "rode como root, num terminal interativo"; exit 1; }
IFS= read -rsp "Token do robô (BotFather): " TOKEN; echo
IFS= read -rp "ID do canal (ex.: -1001234567890): " CHAT
export TOKEN CHAT
python3 -I - <<'PY'
import json, os, re, sys, urllib.error, urllib.request
sys.path.insert(0, "/usr/local/lib/gk-ngfw-fix")
import gklib
from gklib import STATE, write
token, chat = os.environ["TOKEN"].strip(), os.environ["CHAT"].strip()
if not re.fullmatch(r"\d{5,}:[A-Za-z0-9_-]{30,}", token) or not re.fullmatch(r"-?\d{4,}|@\w{4,}", chat):
    sys.exit("Token ou ID do canal fora do formato; nada foi gravado.")
url = f"https://api.telegram.org/bot{token}/sendMessage"
body = json.dumps({"chat_id": chat, "text": "GateKeeper NGFW (gateway): notificações ligadas neste canal."}).encode()
try:
    urllib.request.urlopen(urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}), timeout=15).read()
except urllib.error.HTTPError as e:
    sys.exit(f"O Telegram recusou (HTTP {e.code}): confira o token, o ID e se o robô está no canal. Nada foi gravado.")
except OSError:
    sys.exit("Sem resposta do Telegram. Nada foi gravado.")
cfg = gklib.settings("webhooks")
cfg = cfg if isinstance(cfg, dict) else {}
cfg["targets"] = [t for t in cfg.get("targets") or [] if t.get("id") != "telegram-waf"] + [
    {"id": "telegram-waf", "name": "Telegram (canal do WAF)", "kind": "telegram", "url": url, "chat_id": chat, "enabled": True}]
cfg.setdefault("cooldown_min", 15)
cfg.setdefault("triggers", {"ips_critical": True, "ips_high": False, "quarantine": True, "ndr_high": False, "wan_link": True, "new_path": True})
cfg["enabled"] = True
write(f"{STATE}/settings/webhooks.json", json.dumps(cfg), 0o640, "ngfw")
PY
python3 -I /usr/local/lib/gk-ngfw-fix/notify.py apply
