#!/usr/bin/env python3
"""Real-browser check of the built UI against the real backend (no mocks).

Requires: pip install playwright && playwright install chromium
Optional: CHROMIUM_PATH, UI_SCREENSHOT_DIR, OLLAMA_TEST_MODEL.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parent.parent
PAGES = ["Overview", "Website Assessment", "Web Security Modules", "HTTP Headers", "TLS Assessment",
         "AI Security Testing", "Prompt Injection", "Jailbreak Resistance", "Local AI Models",
         "Test History", "Security Reports", "Plugins & Extensions", "Settings"]


def main() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    data = Path(tempfile.mkdtemp(prefix=".ui-", dir=ROOT))
    env = {**os.environ, "PROMPTLAB_DATA_DIR": str(data), "SQLITE_DB_PATH": str(data / "ui.sqlite"),
           "SECRET_LAB_ADMIN_PASSWORD": "", "API_RATE_LIMIT": "5000/minute"}
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.main:app", "--port", str(port)],
                              cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    problems: list[str] = []
    calls: set[str] = set()
    try:
        for _ in range(80):
            try:
                urllib.request.urlopen(f"{base}/api/v1/health", timeout=2)
                break
            except OSError:
                time.sleep(0.25)
        shots = os.getenv("UI_SCREENSHOT_DIR")
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH") or None)
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.on("pageerror", lambda e: problems.append(f"page error: {e}"))
            page.on("console", lambda m: m.type == "error" and problems.append(f"console: {m.text}"))

            def on_response(r):
                if "/api/v1/" in r.url:
                    calls.add(r.url.split("/api/v1/")[1].split("?")[0])
                if r.status >= 400:
                    problems.append(f"HTTP {r.status} {r.url}")

            page.on("response", on_response)
            page.goto(base)
            page.fill("#auth-username", "admin")
            page.fill("#auth-password", "Ui-Strong-Passw0rd!")
            page.fill("#auth-confirm-password", "Ui-Strong-Passw0rd!")
            page.click("button[type=submit]")
            expect(page.get_by_role("button", name="Settings").first).to_be_visible(timeout=15000)
            for name in PAGES:
                page.get_by_role("button", name=name).first.click()
                page.wait_for_load_state("networkidle")
                page.wait_for_timeout(300)
                if len(page.locator("main").inner_text().strip()) < 40:
                    problems.append(f"{name}: page rendered empty")
                if shots:
                    page.screenshot(path=f"{shots}/{PAGES.index(name):02d}.png")
                print(f"visited {name}")
            model = os.getenv("OLLAMA_TEST_MODEL")
            if model:
                page.get_by_role("button", name="Prompt Injection").first.click()
                page.select_option("#inj-model", model)
                with page.expect_response(lambda r: r.url.endswith("/api/v1/tests/injection"), timeout=200000) as info:
                    page.get_by_role("button", name="Run Local Injection Test").click()
                body = info.value.json()
                if info.value.status != 201 or not body.get("sampleResponse"):
                    problems.append(f"UI inference failed: {info.value.status} {body}")
                page.get_by_role("button", name="Test History").first.click()
                expect(page.locator("main")).to_contain_text(body.get("id", "missing-run-id"), timeout=10000)
                if shots:
                    page.screenshot(path=f"{shots}/inference-history.png")
                print(f"UI-driven inference stored as {body.get('id')}")
            else:
                print("NOT VERIFIED: UI-driven inference (OLLAMA_TEST_MODEL not set)")
            page.set_viewport_size({"width": 390, "height": 844})
            page.wait_for_timeout(300)
            if page.evaluate("document.documentElement.scrollWidth > innerWidth + 1"):
                problems.append("horizontal overflow on a 390px viewport")
            if shots:
                page.screenshot(path=f"{shots}/mobile.png")
            browser.close()
    finally:
        server.terminate()
        server.wait(timeout=10)
        shutil.rmtree(data, ignore_errors=True)
    print(f"API paths called by the browser: {len(calls)}: {sorted(calls)}")
    for item in problems:
        print("PROBLEM", item)
    print("UI SMOKE:", "FAIL" if problems else "PASS")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
