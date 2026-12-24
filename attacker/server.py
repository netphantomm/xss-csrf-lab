import os
import json
from datetime import datetime
from flask import Flask, request, send_from_directory

app = Flask(__name__)
PAYLOAD_DIR = "/app/payloads"
LOG_FILE = "/tmp/attacker.log"


def log_request():
    entry = {
        "ts": datetime.utcnow().isoformat(),
        "method": request.method,
        "path": request.path,
        "query": request.args.to_dict(),
        "form": request.form.to_dict(),
        "headers": {k: v for k, v in request.headers.items()
                    if k.lower() in ("user-agent", "referer", "origin")},
        "cookies": request.cookies.to_dict(),
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    print("[ATTACKER]", json.dumps(entry, ensure_ascii=False), flush=True)


@app.route("/")
def index():
    log_request()
    return """<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>Attacker server</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
  <div class="container">
    <h1>Attacker server</h1>
    <p>Учебная лаба (evil.lab). Используется для демонстрации XSS/CSRF-цепочек.</p>
    <div class="warn">⚠️ Только 127.0.0.1. Никаких внешних целей.</div>

    <h2>Payload'ы</h2>
    <div class="card">
      <p><a href="/p/xss-basic.html">xss-basic.html</a> — reflected XSS alert</p>
      <p><a href="/p/xss-same-origin-fetch.html">xss-same-origin-fetch.html</a> — same-origin POST из XSS</p>
      <p><a href="/p/xss-verify-collector.html">xss-verify-collector.html</a> — проверка через collector</p>
      <p><a href="/p/xss-httponly-negative.html">xss-httponly-negative.html</a> — HttpOnly negative</p>
      <p><a href="/p/csrf-get.html">csrf-get.html</a> — GET CSRF</p>
      <p><a href="/p/csrf-post.html">csrf-post.html</a> — POST CSRF (блокируется SameSite Lax)</p>
      <p><a href="/p/chain-csrf-sqli-xss.html">chain-csrf-sqli-xss.html</a> — CSRF → SQLi → Stored XSS → admin</p>
    </div>
    

    <h2>Collector</h2>
    <p>GET/POST на <code>/collect</code> — логируется.</p>
    <p><a href="/log">Смотреть лог →</a></p>
  </div>
</body>
</html>"""   


@app.route("/p/<path:name>")
def payload(name):
    log_request()
    return send_from_directory(PAYLOAD_DIR, name)


# ДЕНЬ 2: collector-эндпоинт — тот же паттерн, что collector в OWASP Juice Shop.
# Используется обучаемым для подтверждения, что клиентский скрипт реально выполнился.
@app.route("/collect", methods=["GET", "POST"])
def collect():
    log_request()
    return "OK", 200, {"Content-Type": "text/plain"}


@app.route("/log")
def log():
    try:
        content = open(LOG_FILE, encoding="utf-8").read()
    except FileNotFoundError:
        content = "(пусто)"
    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>Attacker log</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
  <div class="container">
    <h1>Attacker log</h1>
    <p>Входящие запросы на <code>evil.lab/collect</code> и <code>evil.lab/p/</code>:</p>
    <pre>{content}</pre>
    <p><a href="/">← назад</a></p>
  </div>
</body>
</html>"""


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)