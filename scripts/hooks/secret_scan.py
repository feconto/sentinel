"""Hook postToolUse(write): busca secretos obvios en el archivo escrito. Determinista, sin agente."""
import json, re, sys, pathlib

PATTERNS = [
    r"AKIA[0-9A-Z]{16}",
    r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
    r"(?i)(password|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"\s]{12,}['\"]",
    r"sk-[A-Za-z0-9]{20,}",
]

try:
    event = json.load(sys.stdin)
except Exception:
    sys.exit(0)

path = (event.get("tool_input") or {}).get("path") or (event.get("tool_input") or {}).get("file_path")
if not path:
    sys.exit(0)
p = pathlib.Path(path)
if not p.is_file() or p.suffix in {".md", ".lock"} or ".env.example" in p.name:
    sys.exit(0)
try:
    text = p.read_text(encoding="utf-8", errors="ignore")
except Exception:
    sys.exit(0)
for pat in PATTERNS:
    if re.search(pat, text):
        print(f"SECRET-SCAN: posible secreto en {p} (patron {pat}). Muévelo a variables de entorno.", file=sys.stderr)
        sys.exit(1)
sys.exit(0)
