"""End-to-end Chromium smoke test against the running local application."""
import os
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen
from playwright.sync_api import sync_playwright

base=os.environ["APP_URL"]
for _ in range(60):
    try:
        with urlopen(base+"/api/health",timeout=1) as response:
            if response.status==200:
                break
    except OSError:
        time.sleep(1)
else:
    raise RuntimeError("Local server did not start.")

with sync_playwright() as p, tempfile.TemporaryDirectory() as tmp:
    browser=p.chromium.launch()
    page=browser.new_page(viewport={"width":1440,"height":900})
    errors=[]
    page.on("pageerror",lambda error: errors.append(str(error)))
    root=Path(tmp)
    page.goto(base)
    assert page.locator("body").is_visible()
    page.get_by_role("link",name="Detection Lab").first.click()
    page.wait_for_url("**/lab")
    csv=root/"sample.csv"
    csv.write_text("url,label\nhttps://example.com,benign\nhttp://paypa1.example/verify/password,phishing\n")
    page.locator("#current").set_input_files(csv)
    page.locator("#run").click()
    page.wait_for_function("document.querySelector('#status').textContent === 'Analysis complete.'")
    assert page.locator("#metrics").get_by_text("ROC-AUC").is_visible()
    for name in ("train","test"):
        f=root/(name+".csv")
        f.write_text("url,label\n"+f"https://a.{name}.example,benign\nhttps://b.{name}.example,benign\nhttp://c.{name}.example/verify,phishing\nhttp://d.{name}.example/password,phishing\n")
    page.locator("#train").set_input_files(root/"train.csv")
    page.locator("#holdout").set_input_files(root/"test.csv")
    page.locator("#ml-run").click()
    page.wait_for_function("document.querySelector('#advanced-status').textContent === 'Evidence ready.'")
    assert page.locator("#advanced-chart progress").count()>=2
    page.locator("#rep-url").fill("https://example.com")
    page.locator("#rep-consent").check()
    page.locator("#rep-run").click()
    page.wait_for_function("document.querySelector('#advanced-status').textContent === 'Evidence ready.'")
    assert "not_configured" in page.locator("#advanced-raw").inner_text()
    assert not errors, errors
    page.screenshot(path="engineering-desktop.png",full_page=True)
    page.set_viewport_size({"width":390,"height":844})
    assert page.locator("#run").is_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 2")
    page.screenshot(path="engineering-mobile.png",full_page=True)
    browser.close()
