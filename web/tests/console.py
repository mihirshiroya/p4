"""Optional Linux browser test. Requires a built web/dist, root .venv and Playwright.

From the repository root run python web/tests/console.py with Chromium installed
(system chromium or playwright install chromium). Uses an isolated ephemeral API.
"""
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from base64 import b64encode
from pathlib import Path
from urllib.request import urlopen

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]


def smoke(browser, url, password):
    page = browser.new_page()
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.goto(url)
    page.fill("[name=name]", "admin")
    page.fill("[name=password]", password)
    page.click("button:text('Sign in')")
    page.wait_for_selector("header small:text('Live')")

    # Inject outside the page so the initial alert requires an SSE revision.
    auth = b64encode(f"admin:{password}".encode()).decode()
    reply = page.request.post(url + "/api/demo", headers={"Authorization": f"Basic {auth}"})
    assert reply.ok and reply.json()["accepted"] > 0
    page.locator("tbody tr").first.click()
    page.click("button:text('Check offline reputation')")
    page.wait_for_selector("form p:has-text('IPsum')")
    page.click("button:text('Copilot')")
    page.click("button:text('Summarize evidence')")
    page.wait_for_selector("text=Investigation summary")
    with page.expect_download() as download:
        page.click("button:text('Export draft')")
    assert "Draft for analyst" in download.value.path().read_text()
    page.click("button:text('Case')")
    page.select_option("select[name=status]", "closed")
    page.fill("[name=assignee]", "Ada")
    page.select_option("select[name=severity]", "critical")
    page.fill("[name=tags]", "demo,test")
    page.fill("[name=note]", "Case verified")
    page.fill("[name=disposition]", "Complete")
    page.click("button:text('Save changes')")
    page.wait_for_selector("text=Changes saved")
    page.wait_for_selector(".audit:has-text('Case verified')")
    page.fill("[name=text]", "Approved for review")
    page.click("button:text('Record decision')")
    page.wait_for_selector(".audit:has-text('Approved for review')")
    page.keyboard.press("Escape")
    page.click("button:text('Events')")
    page.wait_for_selector("tbody tr")
    page.fill("[aria-label='Search events']", "demo")
    page.wait_for_selector("tbody tr")
    page.click("button:text('Accounts')")
    page.fill("form [name=name]", "viewer")
    page.fill("form [name=password]", secrets.token_urlsafe())
    page.click("button:text('Create account')")
    page.wait_for_selector("text=Saved account viewer")
    page.click("button:text('Edit')")
    page.uncheck("[name=enabled]")
    page.click("button:text('Save account')")
    page.wait_for_selector("p:has-text('Disabled')")
    page.click("button:text('Events')")
    page.wait_for_selector("tbody tr")
    page.set_viewport_size({"width": 375, "height": 812})
    assert page.evaluate("document.body.scrollWidth") <= 375
    page.click("button:text('Models & operations')")
    page.wait_for_selector("text=Drift monitoring")
    assert page.evaluate("document.body.scrollWidth") <= 375
    page.click("[aria-label='Sign out']")
    page.fill("[name=name]", "ml")
    page.fill("[name=password]", password)
    page.click("button:text('Sign in')")
    page.wait_for_selector("text=Drift monitoring")
    assert page.locator("button:text('Replay demo')").count() == 0
    assert not errors, errors


def run():
    password = secrets.token_urlsafe()
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{sock.getsockname()[1]}"
        env = dict(
            PATH=os.environ["PATH"], HOME=tmp, DATABASE_URL=f"sqlite:///{tmp}/test.db",
            ADMIN_PASSWORD=password, ML_PASSWORD=password, COPILOT_PROVIDER="off",
        )
        server = subprocess.Popen(
            [ROOT / ".venv/bin/python", "-m", "uvicorn", "api.main:app",
             "--fd", str(sock.fileno()), "--log-level", "warning"],
            cwd=ROOT, env=env, pass_fds=(sock.fileno(),),
        )
        try:
            deadline = time.monotonic() + 90
            while True:
                try:
                    with urlopen(url + "/health", timeout=2) as response:
                        if response.status == 200:
                            break
                except OSError:
                    if time.monotonic() > deadline or server.poll() is not None:
                        raise
                time.sleep(0.25)
            with sync_playwright() as p:
                browser = p.chromium.launch(executable_path=shutil.which("chromium"))
                smoke(browser, url, password)
                browser.close()
        finally:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    run()
    print("Console smoke passed")
