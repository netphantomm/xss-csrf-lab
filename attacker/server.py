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
        "headers": {k: v for k, v in request.headers.items() if k.lower() in ("user-agent","referer","origin")},
        "cookies": request.cookies.to_dict(),
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    print("[ATTACKER]", json.dumps(entry, ensure_ascii=False), flush=True)

@app.route("/")
def index():
    log_request()
    return "Attacker server. Payloads: /p/<name>"

@app.route("/p/<path:name>")
def payload(name):
    log_request()
    return send_from_directory(PAYLOAD_DIR, name)

@app.route("/log")
def log():
    try:
        return "<pre>" + open(LOG_FILE, encoding="utf-8").read() + "</pre>"
    except FileNotFoundError:
        return "<pre>(empty)</pre>"

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
