"""Browser regression test. Run with Python Playwright and Chromium installed."""

import json
import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

base = Path(__file__).resolve().parents[1] / "src/admin"
aliases = ["alpha", "beta"]
connections = []
frames = []
wake_script = (base.parent / "gateway/server/wake.js").read_text()
guest_sockets = []
power_requests = []


def respond(route, request):
    url = request.url
    if url == "https://guest.invalid/":
        return route.fulfill(content_type="text/html", body=(
            '<head><script data-vm="adm" data-admin="true">' + wake_script + '</script></head>'
            '<body><div id="root"><button aria-label="Reconnect" data-phase="connecting" '
            'onclick="this.dataset.phase=\'connected\'">Reconnecting</button></div>'
            '<script>window.__DSH_TRANSPORT__.createWebSocket("wss://guest.invalid/api/remote.mux")</script></body>'
        ))
    if url == "https://guest.invalid/_vmnook/power":
        power_requests.append("status")
        return route.fulfill(body="running" if "wake" in power_requests else "suspended")
    if url == "https://guest.invalid/?retry=1":
        power_requests.append("wake")
        return route.fulfill(status=202)
    if request.method == "POST":
        assert request.post_data_json == dict(action="init")
        return route.fulfill(json=dict(hosts=aliases, local="alpha", revision="fixture"))
    if url.endswith("/admin"):
        return route.fulfill(
            content_type="text/html",
            headers={
                "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "connect-src 'self' wss://portal.invalid; frame-src https://guest.invalid; frame-ancestors 'none'"
            },
            body=(base / "index.html").read_text().replace("__WORKSPACE_ORIGIN__", "https://guest.invalid"),
        )
    if url.endswith("/admin.js"):
        scripts = ["vendor/xterm.js", "vendor/addon-fit.js", "admin.js"]
        return route.fulfill(
            content_type="text/javascript",
            body="\n;\n".join((base / name).read_text() for name in scripts),
        )
    if url.endswith("/admin.css"):
        return route.fulfill(
            content_type="text/css",
            body=(base / "vendor/xterm.css").read_text() + (base / "admin.css").read_text(),
        )
    return route.fulfill(status=404)


def attach(ws):
    connections.append(ws)

    def receive(text):
        msg = json.loads(text)
        frames.append(msg)
        if "target" in msg:
            ws.send('{"ready":true}')
            ws.send(b"\x1b[?2004hroot@beta:/# <script>bad()</script>")

    ws.on_message(receive)


with sync_playwright() as pw:
    chrome = pw.chromium.launch(executable_path=os.getenv("CHROMIUM"), headless=True)
    page = chrome.new_page(
        viewport=dict(width=1320, height=850), permissions=["clipboard-read", "clipboard-write"]
    )
    page.set_default_timeout(5000)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.route("**/*", respond)
    page.route_web_socket("wss://portal.invalid/admin/terminal", attach)
    page.route_web_socket("wss://guest.invalid/api/remote.mux", guest_sockets.append)
    page.goto("https://portal.invalid/admin")
    page.wait_for_selector("#host:enabled")
    assert page.locator("#host").input_value() == ""
    assert page.locator("#open").is_disabled()
    page.select_option("#host", "beta")
    page.evaluate("document.getElementById('open').click()")
    page.frames[1].evaluate("window.parent.postMessage({input:'id'}, '*')")
    assert not connections
    page.click("#open")
    page.locator(".xterm-rows").filter(has_text="bad()").wait_for()
    assert len(connections) == 1 and frames[0]["target"] == "beta"
    assert frames[0]["revision"] == "fixture" and frames[0]["size"][0] > 30
    assert "root@beta" in page.locator("#target").inner_text()
    assert page.locator("#host").is_disabled()
    assert page.locator(".vm").is_visible()
    assert page.locator("#terminal script").count() == 0

    # Suspend inside the portal's sandboxed frame with the host console still open.
    guest = page.frame_locator("iframe")
    guest_sockets[0].close()
    wake = guest.locator("#vmnook-wake")
    wake.wait_for()
    assert wake.inner_text() == "Wake up"
    assert guest.locator("#vmnook-identity").count() == 0
    assert guest.locator("button[data-phase=connecting]").is_hidden()
    assert power_requests == ["status"]
    wake.click()
    guest.locator("button[data-phase=connected]").wait_for()
    assert power_requests == ["status", "wake", "status"]
    assert wake.count() == 0 and len(connections) == 1
    assert not any("input" in frame for frame in frames)
    page.locator(".xterm-helper-textarea").focus()

    # On Linux, xterm sends Ctrl+V to the shell as a literal-next character.
    paste = {"darwin": "Meta+v", "linux": "Control+Shift+v"}.get(sys.platform, "Control+v")
    page.evaluate("navigator.clipboard.writeText('pwd\\nid\\n')")
    page.keyboard.press(paste)
    page.wait_for_timeout(150)
    inputs = [frame["input"] for frame in frames if "input" in frame]
    assert inputs == ["\x1b[200~pwd\rid\x1b[201~"], inputs
    page.keyboard.press("Enter")
    page.wait_for_timeout(100)
    assert frames[-1]["input"] == "\r"
    page.evaluate("navigator.clipboard.writeText('id\\x1b[201~\\nwhoami')")
    page.keyboard.press(paste)
    page.wait_for_selector("#notice")
    assert "blocked" in page.locator("#notice").inner_text()
    for text, expected in [("i\u200bd", "blocked"), ("i\u00add", "blocked"), ("x" * 100000, "too large"), ('"' * 60000, "too large")]:
        page.evaluate("s => navigator.clipboard.writeText(s)", text)
        page.keyboard.press(paste)
        assert expected in page.locator("#notice").inner_text()
    assert len([frame for frame in frames if "input" in frame]) == 2
    page.click("#expand")
    page.set_viewport_size(dict(width=390, height=844))
    page.wait_for_timeout(180)
    assert page.evaluate("document.documentElement.scrollWidth") <= 390
    assert page.locator(".vm").is_visible()
    assert page.locator(".xterm-rows").bounding_box()["width"] <= 390
    assert frames[-1]["size"][0] < frames[0]["size"][0]
    page.click("#close")
    assert page.locator("#panel").is_hidden()
    assert page.locator(".xterm").count() == 0
    aliases.pop()
    page.reload()
    page.wait_for_selector("#open:enabled")
    assert page.locator("#host").input_value() == "alpha"
    assert len(connections) == 1

    for name, flag, label in (("demo", "false", "VM · demo"), ("adm", "true", "ADMIN · adm")):
        page = chrome.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.set_content(
            f'<html><head><title>Harness</title><script data-vm="{name}" data-admin="{flag}">'
            + wake_script + "</script></head><body></body></html>"
        )
        assert page.locator("#vmnook-identity").inner_text() == label
        page.evaluate("document.title='New conversation'")
        page.wait_for_function("label => document.title.startsWith('['+label+']')", arg=label)
        page.close()
    assert errors == [], errors
    print("Portal terminal, framed wake, aliases, bracketed paste, explicit Enter, resize, close and labels passed")
    chrome.close()
