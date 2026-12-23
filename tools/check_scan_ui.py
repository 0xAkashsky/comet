"""Optional offline UI check. Requires Playwright for Python and Chrome."""
import argparse
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

from playwright.sync_api import sync_playwright

STATIC = Path(__file__).resolve().parents[1] / "comet" / "static"
STAGES = ("inventory survey outline trace sweep coverage screen cluster investigate "
          "deep tryharder escalate reproduce observer validate chain closure report").split()


def mock_api(route):
    url = urlsplit(route.request.url)
    if url.hostname != "localhost":
        return route.abort()
    path = url.path
    if path == "/" or path.startswith("/static/"):
        file = STATIC / (Path(path).name or "index.html")
        return route.fulfill(path=file)
    if path == "/api/config":
        return route.fulfill(json={"profiles": [{"name": "demo", "label": "Offline", "available": True}],
                                   "default_profile": "demo", "version": "0.5.0", "skill_version": "local"})
    if path == "/api/sessions/local":
        stages = {key: {"label": key.title(), "state": "done" if i < 8 else "pending"}
                  for i, key in enumerate(STAGES)}
        now = datetime.now(timezone.utc)
        stages["investigate"].update(state="active", total=28, completed=16, detail="16/28 completed",
                                     started_at=(now - timedelta(seconds=49)).isoformat())
        stages["coverage"].update(state="warning")
        stages["investigate"]["label"] = "Investigate"
        session = dict(id="local", repo="examples / music-library", status="running",
                       started_at=(now - timedelta(minutes=6)).isoformat(),
                       profile="Offline", mode_label="Security research", phase="investigate",
                       stages=stages, stats={"usage": {"calls": 42}}, artifacts={"findings": True},
                       execution={"active_tasks": 7, "parallel_limit": 25, "by_stage": {"investigate": 7}})
        titles = ["Track total differs after replay", "Missing album metadata", "Duplicate artist credits",
                  "Playback history out of sync", "Invalid playlist duration", "Artist name truncated"]
        findings = [dict(id=str(i), title=title, severity=["high", "low", "medium"][i % 3],
                         file="library/totals.py", line_start=82, status="candidate", cwe="CWE-682",
                         description="A saved album has an inconsistent track count.",
                         exploit_entrypoint="Import album", impact="The album shows an incorrect track count.",
                         trace=[dict(file="library/importer.py", start=16, end=22),
                                dict(file="library/totals.py", start=80, end=84)])
                    for i, title in enumerate(titles)]
        for finding, file in zip(findings[1:], ["albums", "credits", "history", "playlist", "artists"]):
            finding.update(file=f"library/{file}.py", line_start=16)
            finding["trace"] = [{"file": finding["file"], "start": 16, "end": 22}]
        findings[0]["exploit"] = {"steps": [
            {"file": "library/importer.py", "start": 16, "end": 22, "fact": "Read track metadata."},
            {"file": "library/totals.py", "start": 80, "end": 84, "fact": "Update the saved track count."},
        ]}
        return route.fulfill(json={"session": session, "findings": {"findings": findings}, "log": ["ready"]})
    if path == "/api/sessions":
        return route.fulfill(json={"sessions": []})
    if path == "/api/sessions/local/source":
        query = parse_qs(url.query)
        start = int(query["start"][0]);end = int(query["end"][0])
        first = max(1, start - 8);last = end + 8
        lines = ["    # Saved context" for _ in range(first, last + 1)]
        for line, text in {80: "def update_total(album, tracks):", 81: "    label = '<img src=x onerror=alert(1)>'",
                           82: "    return album.total + len(tracks)"}.items():
            if first <= line <= last:lines[line-first] = text
        return route.fulfill(json={"file": query["file"][0], "start": first, "end": last,
                                  "focus_start": start, "focus_end": end, "total_lines": 200,
                                  "snapshot": True, "lines": lines})
    return route.abort()


def check(page, output):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.route("**/*", mock_api)
    page.add_init_script("""window.tailwind = {};
        window.EventSource = class extends EventTarget {
          static OPEN = 1;
          readyState = 1;
          constructor() { super(); window.stream = this; }
          close() {}
        };
        window.snapshot = () => stream.dispatchEvent(new MessageEvent('snapshot', {data:JSON.stringify({
            session:S.active, findings:S.findings, log:S.logs})}));
    """)
    page.set_default_timeout(5000)
    page.goto("http://localhost/#session=local")
    page.wait_for_selector("#findingRows button")
    assert page.locator("#findingRows button").count() == 5
    assert not page.is_visible("#findingNotice")
    assert page.locator(".segments i").count() == 18
    assert page.locator(".evidence-map li").count() == 4
    assert "Read track metadata" in page.inner_text("#findingBody")
    assert page.text_content("#stageElapsed") and "m" in page.inner_text("#tElapsed")
    assert page.locator("#tSummary").get_attribute("aria-label") == "Scanning"
    page.wait_for_function("document.querySelector('#tSummary').textContent === 'COMET'", timeout=4500)
    page.wait_for_selector(".comet-expansion", timeout=4500)
    assert page.locator(".comet-expansion b").all_text_contents() == list("COMET")
    if output:
        page.screenshot(path=output / "scan-desktop.png")
    page.click("#showFindingCode")
    page.wait_for_selector(".source-line.is-focused")
    assert "library/totals.py:82" in page.inner_text("#sourceTitle")
    assert page.locator(".source-line.is-finding[data-line='82']").count() == 1
    assert page.locator(".source-line.is-focused").bounding_box()["y"] < page.viewport_size["height"]
    assert "Reported finding" in page.inner_text("#sourceContent")
    assert "Update the saved track count" in page.inner_text("#sourceContent")
    assert page.locator(".syntax-keyword").count() > 0
    assert page.locator(".syntax-string").count() > 0
    assert page.locator("#sourceContent img").count() == 0
    assert "<img src=x onerror=alert(1)>" in page.inner_text("#sourceContent")
    # Live snapshots must not replace the editor or disturb its selection/scroll.
    page.evaluate("window.savedEditor = document.querySelector('.source-editor'); snapshot()")
    page.wait_for_function("!S.paintQueued")
    assert page.evaluate("savedEditor.isConnected")
    if output:
        page.screenshot(path=output / "scan-source-desktop.png", full_page=True)
    page.click('.source-link[data-source-file="library/importer.py"]')
    page.wait_for_function("document.querySelector('#sourcePane').getAttribute('aria-busy') === 'false'")
    assert "library/importer.py:16–22" in page.inner_text("#sourceTitle")
    page.locator(".source-editor").press("Escape")
    assert not page.is_visible("#sourcePane")
    assert page.locator("#showFindingCode").get_attribute("aria-expanded") == "false"
    # A failed preview is local to the pane and can be retried.
    def unavailable(route):route.fulfill(status=400, json={"error": "Saved source unavailable"})
    page.route("**/source?*", unavailable)
    page.click("#showFindingCode")
    page.wait_for_selector("[data-source-retry]")
    assert "Saved source unavailable" in page.inner_text("#sourceContent")
    page.unroute("**/source?*", unavailable)
    page.click("[data-source-retry]")
    page.wait_for_selector(".source-line.is-focused")
    def old_server(route):route.fulfill(status=400, json={"error": "Unknown session endpoint"})
    page.route("**/source?*", old_server)
    page.click("#showFindingCode")
    page.wait_for_function("document.querySelector('#sourcePane').getAttribute('aria-busy') === 'false'")
    assert "Restart Comet" in page.inner_text("#sourceContent")
    assert page.locator("[data-source-retry]").count() == 0
    page.unroute("**/source?*", old_server)
    page.click('#findingRows [data-key="1"]')
    assert not page.is_visible("#sourcePane")
    page.click('#findingRows [data-key="0"]')
    page.click('[data-key="Research"]')
    assert "16/28" in page.inner_text("#phaseDetail")
    assert page.locator("#phaseDetail").bounding_box()["height"] <= 220
    assert page.evaluate("getComputedStyle(document.querySelector('#phaseDetail')).backdropFilter.includes('blur')")
    if output:
        page.screenshot(path=output / "scan-dropdown.png")
    page.evaluate("document.querySelector('#findingRows').scrollTop = 1e9")
    page.locator('#findingRows [data-key="5"]').click()
    page.click('[data-view="details"]')
    page.evaluate("""() => {
      S.findings.findings[5].description = '<b>updated</b>';
      S.findings.findings[0].status = 'source_proven';
      snapshot();
    }""")
    page.wait_for_selector("#findingNotice")
    assert "verified" in page.inner_text("#noticeText")
    assert "<b>updated</b>" in page.inner_text("#findingBody")
    assert page.is_visible("#phaseDetail")
    page.click("#openNotice")
    assert "Track total" in page.inner_text("#findingTitle")
    page.evaluate("snapshot()")
    page.wait_for_function("!S.paintQueued")
    assert not page.is_visible("#findingNotice")
    page.click('[data-key="Research"]')
    page.fill("#findingSearch", "Artist name")
    assert page.locator("#findingRows button").count() == 1
    page.fill("#findingSearch", "")
    page.click('[data-key="high"]')
    assert page.locator("#findingRows button").count() == 2
    page.click('[data-key="high"]')
    page.evaluate("""() => {
      const rows = S.findings.findings;
      rows.push({...rows[1], id:'recent', title:'New album record', status:'candidate',
        trace:[], file:'', line_start:null, impact:'', exploit_entrypoint:''});
      snapshot();
    }""")
    page.wait_for_selector("#findingNotice")
    assert "unverified" in page.inner_text("#noticeText")
    if output:
        page.wait_for_timeout(280)
        page.screenshot(path=output / "scan-notice.png")
    page.click("#openNotice")
    assert "No path evidence" in page.inner_text("#findingBody")
    page.set_viewport_size({"width": 390, "height": 844})
    page.locator('#findingRows [data-key="0"]').click()
    assert "Track total" in page.inner_text("#findingTitle")
    page.click("#showFindingCode")
    page.wait_for_selector(".source-line.is-focused")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if output:
        page.screenshot(path=output / "scan-source-mobile.png", full_page=True)
    page.click("#closeSource")
    page.evaluate("window.scrollTo(0,0)")
    if output:
        page.screenshot(path=output / "scan-mobile.png", full_page=True)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.evaluate("""() => {
      const first = S.findings.findings[0];
      first.exploit.steps[0].file = 'long'.repeat(100) + '.py';
      first.title = 'title'.repeat(80);
      snapshot();
    }""")
    page.wait_for_function("document.querySelector('#findingTitle').textContent.length === 400")
    assert page.evaluate("""() => {
      const title = document.querySelector('#findingTitle');
      const row = document.querySelector('#findingRows button > span');
      return title.scrollHeight <= title.clientHeight + 1 && row.scrollHeight <= row.clientHeight + 1;
    }""")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.fill("#findingSearch", "title")
    page.fill("#findingSearch", "")
    page.evaluate("""() => {
      const rows = S.findings.findings;
      for(let i=0;i<1000;i++) rows.push({...rows[1], id:'item-'+i});
      snapshot();
    }""")
    page.wait_for_selector("#findingNotice")
    assert page.locator("#findingRows button").count() == 5
    # Scroll appends a batch without replacing earlier rows or changing selection.
    page.evaluate("""() => {
      window.firstRow = document.querySelector('#findingRows button');
      document.querySelector('#findingRows').scrollTop = 1e9;
    }""")
    page.wait_for_function("document.querySelectorAll('#findingRows button').length === 10")
    assert page.evaluate("firstRow.isConnected")
    assert len(page.inner_text("#findingTitle")) == 400
    page.evaluate("document.querySelector('#findingRows').scrollTop = 1e9")
    page.wait_for_function("document.querySelectorAll('#findingRows button').length === 15")
    for count in range(20, 46, 5):
        page.evaluate("document.querySelector('#findingRows').scrollTop = 1e9")
        page.wait_for_function(f"document.querySelectorAll('#findingRows button').length === {count}")
    page.locator('#findingRows [data-key="item-35"]').click()
    page.evaluate("""() => {
      window.savedScroll = document.querySelector('#findingRows').scrollTop;
      snapshot();
    }""")
    page.wait_for_function("!S.paintQueued")
    assert page.evaluate("document.querySelector('#findingRows').scrollTop === savedScroll")
    page.evaluate("document.querySelector('#findingRows').scrollTop = 0")
    page.locator('#findingRows [data-key="0"]').click()
    page.fill("#findingSearch", "item-that-does-not-exist")
    page.wait_for_selector("#findingEmpty")
    page.fill("#findingSearch", "")
    assert page.locator("#findingRows button").count() == 5
    assert page.locator("#findingNotice").count() == 1
    page.mouse.move(0, 0)
    page.wait_for_selector("#findingNotice", state="hidden", timeout=10000)
    # The real server provides fresh objects even on a log-only snapshot.
    result = page.evaluate("""async () => {
      const list = document.querySelector('#findingRows').firstChild;
      const body = document.querySelector('#findingBody').firstChild;
      const times = [];
      const realPaint = paint;
      paint = () => {
        const start = performance.now();
        realPaint();
        document.querySelector('#findingFocus').getBoundingClientRect();
        times.push(performance.now() - start);
      };
      for(let i=0;i<20;i++) {
        await new Promise(requestAnimationFrame);
        S.logs.push('example');
        snapshot();
      }
      await new Promise(requestAnimationFrame);
      paint = realPaint;
      return [list.isConnected && body.isConnected, times.sort((a,b)=>a-b)[10]];
    }""")
    assert result[0]
    print(f"1,007 findings, median snapshot DOM update and layout {result[1]:.1f} ms")
    page.evaluate("S.findings.findings=[]; snapshot()")
    page.wait_for_selector("#findingEmpty")
    assert not page.is_visible("#findingWorkspace")
    page.click("#tTrace summary")
    assert page.is_visible("#tLog") and "example" in page.inner_text("#tLog")
    page.click("#tTrace summary")
    page.click("#exports summary")
    assert page.is_visible("#tArtifacts a")
    page.click("#exports summary")
    page.click("#runInfo summary")
    assert page.is_visible("#activeConfigLabel")
    page.click("#runInfo summary")
    page.evaluate("S.active.execution.by_stage.validate=1; snapshot()")
    page.wait_for_function("document.querySelectorAll('#tPhases [aria-current]').length === 2")
    page.evaluate("S.active.status='paused'; snapshot()")
    page.wait_for_selector("#tResumeBtn")
    assert not page.is_visible("#tPauseBtn")
    page.evaluate("S.active.status='completed_with_warnings'; snapshot()")
    page.wait_for_function("document.querySelector('#tSummary').getAttribute('aria-label') === 'Completed'")
    page.emulate_media(reduced_motion="reduce")
    page.wait_for_function("document.querySelector('#tSummary').textContent === 'Completed'")
    page.evaluate("S.active.status='completed'; snapshot()")
    page.wait_for_function("document.querySelector('#tSummary').textContent === 'Completed'")
    page.emulate_media(reduced_motion="no-preference")
    page.click("#newSessionBtn")
    assert not page.is_visible("#findingNotice")
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto("http://localhost/#session=local")
    page.wait_for_selector("#findingRows button")
    page.evaluate("S.findings.findings=[]; snapshot()")
    page.wait_for_selector("#phaseDetail")
    assert page.is_visible("#findingEmpty")
    if output:
        page.screenshot(path=output / "scan-stages.png")
    assert not errors, errors


if __name__ == "__main__":
    os.environ["COMET_TEST_ONLY_COMPOSER"] = "1"
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        try:
            check(browser.new_page(viewport={"width": 1280, "height": 900}, device_scale_factor=2), args.screenshots)
        finally:
            browser.close()
