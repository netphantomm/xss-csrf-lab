import os
import time
from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout

TARGET = "http://target.lab"
ADMIN_USER = "admin"
ADMIN_PASS = "admin123"
INTERVAL_SEC = 25
CHROMIUM_PATH = os.environ.get("CHROMIUM_PATH", "/usr/bin/chromium")


def launch(p):
    kwargs = {
        "headless": True,
        "args": ["--no-sandbox", "--disable-dev-shm-usage"],
    }
    if os.path.exists(CHROMIUM_PATH):
        kwargs["executable_path"] = CHROMIUM_PATH
    return p.chromium.launch(**kwargs)


def run_once():
    with sync_playwright() as p:
        browser = launch(p)
        ctx = browser.new_context()
        page = ctx.new_page()

        try:
            page.goto(f"{TARGET}/login", wait_until="networkidle")
            page.fill('input[name="username"]', ADMIN_USER)
            page.fill('input[name="password"]', ADMIN_PASS)
            page.click('button[type="submit"]')
            page.wait_for_url("**/profile", timeout=5000)
        except PWTimeout:
            print("[BOT] login failed", flush=True)
            browser.close()
            return

        try:
            page.goto(f"{TARGET}/chat", wait_until="networkidle")
            page.wait_for_timeout(2000)
        except Exception as e:
            print(f"[BOT] /chat error: {e}", flush=True)

        browser.close()


if __name__ == "__main__":
    print(f"[BOT] started, interval={INTERVAL_SEC}s", flush=True)
    while True:
        try:
            run_once()
            print("[BOT] cycle done", flush=True)
        except Exception as e:
            print(f"[BOT] error: {e}", flush=True)
        time.sleep(INTERVAL_SEC)