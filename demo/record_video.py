"""Record the 1-minute demo video from the running system (start demo.run_local first).

    pip install playwright        (uses the installed Google Chrome)
    python -m demo.record_video   -> demo_video/MuleSieve_demo.mp4
    python -m demo.record_video --state other_state_dir   (if run_local used --state)

Nothing is staged: every screen is the real app talking to the real services.
Each scene is recorded on its own, trimmed to its useful part, captioned, and
joined with ffmpeg. The order follows what the judges need to see:
stop -> privacy -> cooling-off -> correction -> leak test.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import subprocess
from pathlib import Path

from playwright.async_api import async_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "demo_video"
_ap = argparse.ArgumentParser()
_ap.add_argument("--state", default=str(ROOT / "demo_state"))
CFG = json.loads((Path(_ap.parse_args().state) / "config.json").read_text())
APP = CFG["banks"]["DEMO-BANK-A"]["url"] + "/"
OPS = CFG["builder_url"] + "/"
W, H = 1920, 1080
ZOOM = 1.3

CAPTION_JS = """(t) => {
  let c = document.getElementById('__cap');
  if (!c) {
    c = document.createElement('div'); c.id = '__cap';
    c.style.cssText = 'position:fixed;left:0;right:0;bottom:0;padding:16px 36px;background:#13213A;color:#fff;' +
      'font:500 28px Bahnschrift,Segoe UI,sans-serif;z-index:99999;line-height:1.35;text-align:center';
    document.body.appendChild(c);
  }
  c.textContent = t;
}"""


async def caption(page, text):
    await page.evaluate(CAPTION_JS, text)


async def scene(browser, name, fn):
    ctx = await browser.new_context(viewport={"width": W, "height": H},
                                    record_video_dir=str(OUT / "raw" / name),
                                    record_video_size={"width": W, "height": H})
    page = await ctx.new_page()
    marks = await fn(page)
    await ctx.close()
    vid = next((OUT / "raw" / name).glob("*.webm"))
    return vid, marks


async def zoomed(page, url):
    await page.goto(url)
    await page.evaluate(f"document.body.style.zoom = {ZOOM}")
    await page.wait_for_timeout(600)


async def type_payee(page, payee):
    await page.click("#payee")
    await page.fill("#payee", "")
    await page.type("#payee", payee, delay=35)
    await page.click("#check")


async def s_stop(page):
    await zoomed(page, APP)
    await caption(page, "A customer is about to pay a stranger who promised high returns.")
    t0 = asyncio.get_running_loop().time()
    await page.wait_for_timeout(1500)
    await type_payee(page, "wealthdesk.official@paydemo")
    await page.wait_for_timeout(2000)
    await caption(page, "Stopped in milliseconds. The payee is on the national mule list.")
    await page.wait_for_timeout(3500)
    await caption(page, "Two of three key holders answered. They saw only noise, never the payee.")
    await page.wait_for_timeout(4500)
    return t0


async def s_cool(page):
    await zoomed(page, APP)
    await caption(page, "This payee is only suspected by its own bank.")
    await type_payee(page, "quickloans.help@ybldemo")
    await page.wait_for_timeout(1500)
    await page.click("#pay")
    await caption(page, "So the payment waits 60 minutes. The customer can cancel.")
    await page.wait_for_timeout(2600)
    await page.click("#cancel")
    await page.wait_for_timeout(1600)


async def s_correct(page):
    await zoomed(page, OPS + "?focus=network")
    await caption(page, "Every bank holds only tokens. Zero readable identifiers.")
    await page.wait_for_timeout(4000)
    await zoomed(page, OPS + "?focus=correct")
    await caption(page, "A shopkeeper was wrongly flagged. One click removes him everywhere.")
    await page.wait_for_timeout(1800)
    await page.click("#remove")
    await page.wait_for_selector("#job .big", timeout=600_000)
    await caption(page, "Every bank switched in under a second.")
    await page.wait_for_timeout(3500)


async def s_clear(page):
    await zoomed(page, APP)
    await caption(page, "He can be paid again.")
    await type_payee(page, "anil.traders@okdemo")
    await page.wait_for_timeout(3000)


async def s_leak(page):
    await zoomed(page, OPS + "?focus=leak")
    await caption(page, "An insider steals a bank's list and tests 20,000 phone numbers.")
    await page.wait_for_timeout(1500)
    await page.click("#leak")
    await page.wait_for_selector("#leakout .leak", timeout=600_000)
    await caption(page, "Hashed list: every flagged number found. MuleSieve's list: none.")
    await page.wait_for_timeout(5000)


def ffmpeg(*args):
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *args], check=True)


async def main():
    if (OUT / "raw").exists():
        shutil.rmtree(OUT / "raw")
    OUT.mkdir(exist_ok=True)
    async with async_playwright() as p:
        browser = await p.chromium.launch(channel="chrome")
        parts = []
        for name, fn, tail in [("1_stop", s_stop, 13.5), ("2_cool", s_cool, 8.5), ("3_correct", s_correct, 16.0),
                               ("4_clear", s_clear, 3.5), ("5_leak", s_leak, (3.8, 6.0))]:
            vid, _ = await scene(browser, name, fn)
            parts.append((name, vid, tail))
            print("recorded", name, flush=True)
        await browser.close()
    # Trim each scene: drop the page-load second at the start; for the leak
    # test, cut the wait while it runs.
    clips = []
    for name, vid, tail in parts:
        dur = float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of",
                                    "default=nw=1:nk=1", str(vid)], capture_output=True, text=True).stdout)
        out = OUT / "raw" / f"{name}.mp4"
        if isinstance(tail, tuple):   # keep the start up to tail[0] s and the last tail[1] s
            keep = "between(t,0.8,{:.2f})+gte(t,{:.2f})".format(tail[0], dur - tail[1])
            ffmpeg("-i", str(vid), "-vf", f"select='{keep}',setpts=N/FRAME_RATE/TB", "-r", "30",
                   "-an", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "18", str(out))
        else:
            start = max(0.0, dur - tail)
            ffmpeg("-ss", f"{start:.2f}", "-i", str(vid), "-r", "30", "-an", "-c:v", "libx264",
                   "-pix_fmt", "yuv420p", "-crf", "18", str(out))
        clips.append(out)
    lst = OUT / "raw" / "list.txt"
    lst.write_text("".join(f"file '{c.as_posix()}'\n" for c in clips))
    final = OUT / "MuleSieve_demo.mp4"
    ffmpeg("-f", "concat", "-safe", "0", "-i", str(lst), "-c:v", "libx264", "-pix_fmt", "yuv420p",
           "-crf", "20", "-movflags", "+faststart", str(final))
    d = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of",
                        "default=nw=1:nk=1", str(final)], capture_output=True, text=True).stdout.strip()
    print(f"wrote {final} ({float(d):.1f} s)")


if __name__ == "__main__":
    asyncio.run(main())
