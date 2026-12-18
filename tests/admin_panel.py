"""Optional UI exercise. Run with Python Playwright and Chromium installed."""

import os
from pathlib import Path

from playwright.sync_api import sync_playwright

base = Path(__file__).resolve().parents[1] / "src/admin"
events = []


def respond(route, request):
    url = request.url
    if "guest." in url:
        return route.fulfill(content_type="text/html", body="<p>Harness</p>")
    if request.method == "GET":
        filename = "index.html" if url.endswith("/admin") else url.split("/")[-1]
        typ = {"html": "text/html", "js": "application/javascript", "css": "text/css"}.get(
            filename.split(".")[-1]
        )
        if not typ:
            return route.fulfill(status=404)
        return route.fulfill(
            content_type=typ,
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-src https://guest.invalid; frame-ancestors 'none'"
            },
            body=(base / filename)
            .read_text()
            .replace("__WORKSPACE_ORIGIN__", "https://guest.invalid"),
        )
    req = request.post_data_json
    events.append(req)
    action = req["action"]
    if action == "init":
        result = dict(hosts=["alpha", "beta"], local="alpha")
    if action == "peek":
        result = dict(host="", id="c" * 32, command="printf 'one\\n'\nprintf 'two'")
    if action == "plan":
        result = dict(
            target=req["target"], command=req["command"], job="d" * 32, cwd="/", user="root"
        )
    if action in ("cancel", "answer", "approve"):
        result = dict(ok=True)
    if action == "status":
        result = dict(state="done", code=0, output="one\ntwo <script>bad()</script>")
    route.fulfill(json=result)


with sync_playwright() as pw:
    chrome = pw.chromium.launch(executable_path=os.getenv("CHROMIUM"), headless=True)
    page = chrome.new_page(viewport=dict(width=1320, height=850))
    page.set_default_timeout(4500)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.route("**/*", respond)
    page.goto("https://portal.invalid/admin")
    page.wait_for_selector("#check")
    page.select_option("#host", "beta")
    page.click("#check")
    page.wait_for_selector("#run")
    assert page.locator("#command").input_value().endswith("two'")
    assert all(v["action"] != "approve" for v in events)
    page.click("#edit")
    assert not page.locator("#run").is_visible()
    page.fill("#command", "echo one\necho new")
    page.click("#edit")
    page.wait_for_selector("#run")
    assert "beta" in page.locator("#scope").inner_text()
    page.click("#run")
    page.wait_for_selector("#result")
    evt = [v for v in events if v["action"] == "approve"]
    assert (
        len(evt) == 1 and evt[0]["command"] == "echo one\necho new" and evt[0]["target"] == "beta"
    )
    assert page.locator("#share").input_value() == ""
    page.reload()
    page.click("#recover")
    page.wait_for_selector("#result")
    assert "bad()" in page.locator("#output").inner_text()
    page.fill("#share", "one")
    page.click("#send")
    page.wait_for_selector("#check")
    assert events[-1]["output"] == "one"
    page.set_viewport_size(dict(width=390, height=844))
    page.click("#check")
    page.wait_for_selector("#run")
    assert page.evaluate("document.documentElement.scrollWidth") <= 390
    page.click("#cancel")
    page.wait_for_selector("#check")
    assert events[-1]["code"] == 130 and len([m for m in events if m["action"] == "approve"]) == 1
    assert errors == [], errors
    print(
        "Chrome desktop and phone: select, preview, review edits, run once, recover, share excerpt, cancel OK"
    )
    chrome.close()
