"""Uses the built app the way a person does: whole computer, real browser window, every button.

Usage: python run_screen_test.py PATH_TO_APP PROGRAM_NAME START_COMMAND...
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

failed = 0


def check(name, ok, more=""):
    global failed
    failed += not ok
    print(("PASS | " if ok else "FAIL | ") + name + (" | " + str(more) if more != "" else ""), flush=True)


work = Path(tempfile.mkdtemp())
settings = Path.home() / "awreader-test.json"
settings.write_text(json.dumps({"base": "https://example.com", "log": str(work / "app.log")}))
(Path.home() / "Agent Watch" / "notice-accepted.txt").unlink(missing_ok=True)  # a first start, whatever ran before
key = work / "key"
app = subprocess.Popen([sys.argv[1], "--headless-server", "--key-file", str(key), "--port", "18799"])
subprocess.Popen(sys.argv[3:])
time.sleep(15)
with sync_playwright() as play:
    page = play.chromium.launch().new_page(viewport={"width": 1280, "height": 900})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))

    def text(where):
        return page.inner_text(where)

    def until(what, seconds):
        start = time.time()
        while time.time() - start < seconds:
            if what():
                return round(time.time() - start, 1)
            page.wait_for_timeout(250)
        return None

    page.goto("http://127.0.0.1:18799/#" + key.read_text())
    page.wait_for_selector("#agree[open]", timeout=20000)
    page.click("#agYes")
    page.click("#howto")
    check("How to use opens", page.is_visible("#howT") and "Decrypt" in text("#how"))
    page.click("#howClose")
    page.click("#tab-connectors")
    page.fill("#target", sys.argv[2])
    page.press("#target", "Tab")
    page.click("#tab-access")
    check("Access says plainly when it cannot check an app", until(lambda: "yet" in text("#acSub"), 10) is not None and not page.is_visible("#acBox"), text("#acSub"))
    page.click("#start")  # the whole computer, as a person would
    page.click("#tab-engineering")
    page.click("#steps button:nth-child(4)")
    check("a graph button answers at once, ready or not", until(lambda: text("#stepText") != "Start a watch to build the graph.", 3) is not None, text("#stepText"))
    took = until(lambda: page.locator("#steps .cur").count() == 1, 40)
    check("the app is taken apart soon", took is not None, took)
    page.click("#steps button:nth-child(3)")
    check("a graph button works", "groups by type" in text("#stepText"), text("#stepText"))
    page.click("#tab-customer")
    check("calls show on the map", until(lambda: page.locator("#map .n").count() > 1, 40) is not None, text("#nPlaces"))
    page.screenshot(path=str(work / "1.png"), full_page=True)
    page.click("#tab-run")
    check("Real run says a watch is running", until(lambda: "is running" in text("#run"), 10) is not None)
    page.wait_for_timeout(8000)
    page.click("#stop")
    check("Stop shows that it heard you", "Stopping" in text("#stop"))
    took = until(lambda: text("#stop") == "Stop" and page.is_disabled("#stop"), 60)
    check("Stop ends a whole computer watch within 12 seconds", took is not None and took < 12, took)
    check("the report is there", until(lambda: page.locator("#run .qs .q").count() >= 9, 10) is not None, text("#run h2 >> nth=0"))
    page.screenshot(path=str(work / "2.png"), full_page=True)
    page.click("#start")
    page.wait_for_timeout(6000)
    page.click("#tab-decrypt")
    check("Decrypt can be turned on while a watch runs", page.is_enabled("#rtOpen"))
    page.click("#rtOpen")
    page.click("#rtYes")
    took = until(lambda: text("#rtState").startswith("On"), 60)
    check("reading turns on", took is not None, text("#rtState") + " " + text("#rtSub"))
    took = until(lambda: page.locator("#rtList button").count() > 1, 60)
    check("messages show up", took is not None, took)
    if took is not None:
        page.click("#rtList button >> nth=0")
        print(text("#rtList")[:300].replace("\n", " / "))
        print(text("#rtBody")[:300].replace("\n", " / "))
        check("a message opens", len(text("#rtBody")) > 40)
    else:
        print(text("#rtViewSub"), text("#sub"))
    page.screenshot(path=str(work / "3.png"), full_page=True)
    page.click("#stop")
    took = until(lambda: text("#stop") == "Stop" and page.is_disabled("#stop"), 60)
    check("Stop works with reading on", took is not None and took < 25, took)
    page.click("#tab-run")
    check("the report says what was sent", until(lambda: "What did it send?" in text("#run") and "Not read" not in text("#run"), 10) is not None)
    check("no script errors", not errors, errors)
app.kill()
settings.unlink(missing_ok=True)
subprocess.run(["taskkill", "/F", "/IM", sys.argv[2]] if os.name == "nt" else ["pkill", "-x", sys.argv[2]], capture_output=True)
out = os.environ.get("SHOTS")
if out:
    Path(out).mkdir(parents=True, exist_ok=True)
    for shot in work.glob("*.png"):
        (Path(out) / shot.name).write_bytes(shot.read_bytes())
print("Failed: " + str(failed))
sys.exit(bool(failed))
