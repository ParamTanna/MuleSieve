"""Record the 1-minute demo video from the running system (start demo.run_local first).

    pip install playwright        (uses the installed Google Chrome)
    python -m demo.record_video --reset   -> demo_video/MuleSieve_demo.mp4
    python -m demo.record_video --state other_state_dir --reset   (if run_local used --state)

Nothing is staged: every screen is the real app talking to the real services.
--reset first puts the demo's wrongly flagged shopkeeper back on the list and
changes the key, so every lookup in the video really goes to the key holders
(a key change empties every bank's cache). Each scene is recorded on its own,
cut to the marked parts, captioned, and joined with ffmpeg. The order follows
what the judges need to see: stop -> privacy -> cooling-off -> correction ->
leak test. A short outline marks the part of the screen each caption is about.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import subprocess
import time
from pathlib import Path

import httpx
from playwright.async_api import async_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "demo_video"
_ap = argparse.ArgumentParser()
_ap.add_argument("--state", default=str(ROOT / "demo_state"))
_ap.add_argument("--reset", action="store_true", help="re-flag the shopkeeper and change the key first")
_ap.add_argument("--voice", default=None, help="folder with 01.mp3 ... 14.mp3, one per caption line")
_ap.add_argument("--only", default=None, help="comma-separated scene names to record, e.g. 5_leak")
_ap.add_argument("--out", default=None, help="output file (default demo_video/MuleSieve_demo.mp4)")
ARGS = _ap.parse_args()
CFG = json.loads((Path(ARGS.state) / "config.json").read_text())
APP = CFG["banks"]["DEMO-BANK-A"]["url"] + "/"
OPS = CFG["builder_url"] + "/"
W, H = 1920, 1080
ZOOM = 1.3
SHOP = [{"kind": "vpa", "value": "anil.traders@okdemo", "source": 1},
        {"kind": "mob", "value": "9889234567", "source": 1},
        {"kind": "acc", "value": "DEMO0OKD002:30200098765432", "source": 1}]

# The captions, in order. With --voice, file NN.mp3 is this line spoken, and the
# caption stays on screen until the line has been said.
LINES = {
    1: "A customer is about to pay a stranger promising high returns.",
    2: "Stopped in milliseconds. The payee is on the national mule list.",
    3: "Two of three key holders answered, each with a proof.",
    4: "Each coloured strip is a 32-byte number: all the key holders ever see.",
    5: "They never learn the payee, or the result.",
    6: "This payee is only suspected, by its own bank.",
    7: "So the payment waits an hour, and the customer can cancel.",
    8: "Every bank holds only tokens. Zero readable identifiers.",
    9: "A shopkeeper was wrongly flagged. One click clears him everywhere.",
    10: "Every bank switched in under a second.",
    11: "He can be paid again.",
    12: "An insider steals a bank's list and tests 20,000 numbers.",
    13: "A hashed list leaks every flagged number. MuleSieve's list leaks none.",
    14: "Only two stolen key shares could change that, so the holders are separate institutions.",
}
VOICE: dict[int, Path] = {}
GAP = 0.3                      # pause after each spoken line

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

HIGHLIGHT_JS = """(sel) => {
  if (!document.getElementById('__hlstyle')) {
    const s = document.createElement('style'); s.id = '__hlstyle';
    s.textContent = '.__hl { outline: 4px solid #F2A900 !important; outline-offset: 6px; border-radius: 10px; }';
    document.head.appendChild(s);
  }
  document.querySelectorAll('.__hl').forEach(e => e.classList.remove('__hl'));
  if (sel) document.querySelectorAll(sel).forEach(e => e.classList.add('__hl'));
}"""


async def line(page, rec, n, highlight=None):
    """Show caption n (and outline what it is about); log when it appeared."""
    await page.evaluate(CAPTION_JS, LINES[n])
    await page.evaluate(HIGHLIGHT_JS, highlight)
    rec.lines.append((n, time.monotonic() - rec.t0))
    rec.shown[n] = time.monotonic()


async def mark(page, highlight):
    await page.evaluate(HIGHLIGHT_JS, highlight)


async def settle(page, rec, n, minimum):
    """Wait until caption n has been up for `minimum` s and its voice line has finished."""
    need = max(minimum, (duration(VOICE[n]) + GAP) if n in VOICE else 0)
    left = need - (time.monotonic() - rec.shown[n])
    if left > 0:
        await page.wait_for_timeout(int(left * 1000))


class Rec:
    """Marks which parts of a scene's raw recording to keep (seconds from its start)."""
    def __init__(self):
        self.t0 = time.monotonic()
        self.parts, self.open = [], None
        self.lines, self.shown = [], {}

    def start(self):
        self.open = time.monotonic() - self.t0

    def stop(self):
        self.parts.append((self.open, time.monotonic() - self.t0))
        self.open = None


async def scene(browser, name, fn):
    ctx = await browser.new_context(viewport={"width": W, "height": H},
                                    record_video_dir=str(OUT / "raw" / name),
                                    record_video_size={"width": W, "height": H})
    page = await ctx.new_page()
    rec = Rec()
    await fn(page, rec)
    if rec.open is not None:
        rec.stop()
    await ctx.close()
    vid = next((OUT / "raw" / name).glob("*.webm"))
    return vid, rec.parts, rec.lines


async def zoomed(page, url):
    await page.goto(url)
    await page.evaluate(f"document.body.style.zoom = {ZOOM}")
    await page.wait_for_timeout(700)


async def type_payee(page, payee):
    await page.click("#payee")
    await page.fill("#payee", "")
    await page.type("#payee", payee, delay=45)
    await page.click("#check")


async def s_stop(page, rec):
    await zoomed(page, APP)
    rec.start()
    await line(page, rec, 1)
    await page.wait_for_timeout(1200)
    await type_payee(page, "wealthdesk.official@paydemo")
    await page.wait_for_selector(".verdict")
    await settle(page, rec, 1, 4.2)
    await line(page, rec, 2, ".verdict")
    await settle(page, rec, 2, 4.0)
    await line(page, rec, 3, ".holders")
    await settle(page, rec, 3, 3.8)
    await line(page, rec, 4, ".flow .strip")
    await settle(page, rec, 4, 4.6)
    await line(page, rec, 5, ".saw")
    await settle(page, rec, 5, 3.0)


async def s_cool(page, rec):
    await zoomed(page, APP)
    rec.start()
    await line(page, rec, 6)
    await page.wait_for_timeout(500)
    await type_payee(page, "quickloans.help@ybldemo")
    await page.wait_for_selector(".verdict")
    await mark(page, ".verdict")
    await settle(page, rec, 6, 3.4)
    await page.click("#pay")
    await line(page, rec, 7, ".countdown")
    await page.wait_for_timeout(2600)
    await page.click("#cancel")
    await mark(page, None)
    await settle(page, rec, 7, 4.2)


async def s_correct(page, rec):
    await zoomed(page, OPS + "?focus=network")
    rec.start()
    await line(page, rec, 8, ".zero")
    await settle(page, rec, 8, 3.8)
    rec.stop()
    await zoomed(page, OPS + "?focus=correct")
    rec.start()
    await line(page, rec, 9, "#remove")
    await page.wait_for_timeout(1600)
    await page.click("#remove")
    await page.wait_for_selector("#job .big", timeout=600_000)
    await settle(page, rec, 9, 3.4)
    await line(page, rec, 10, "#job .big")
    await settle(page, rec, 10, 3.4)


async def s_clear(page, rec):
    await zoomed(page, APP)
    rec.start()
    await line(page, rec, 11)
    await type_payee(page, "anil.traders@okdemo")
    await page.wait_for_selector(".verdict")
    await mark(page, ".verdict")
    await settle(page, rec, 11, 3.2)


async def s_leak(page, rec):
    await zoomed(page, OPS + "?focus=leak")
    rec.start()
    await line(page, rec, 12)
    await page.wait_for_timeout(1800)
    await page.click("#leak")
    await page.wait_for_timeout(900)
    await settle(page, rec, 12, 3.4)
    rec.stop()                                   # cut the rest of the wait while the test runs
    await page.wait_for_selector("#leakout .leak", timeout=600_000)
    rec.start()
    await line(page, rec, 13, ".leak .what:nth-child(1), .leak .what:nth-child(4)")
    await settle(page, rec, 13, 4.0)
    await line(page, rec, 14)
    await settle(page, rec, 14, 4.4)


def reset():
    """Put the shopkeeper back on the list and change the key (empties every bank's cache)."""
    hdr = {"authorization": "Bearer " + CFG["admin_secret"]}
    B = CFG["builder_url"]

    def job(path, body):
        jid = httpx.post(B + path, headers=hdr, json=body, timeout=30).json()["job"]
        while True:
            j = httpx.get(f"{B}/admin/job/{jid}", timeout=30).json()
            if j["status"] != "running":
                return j
            time.sleep(1)

    print("reset: re-flagging the shopkeeper:", job("/admin/correct", {"add": SHOP, "note": "reset for the demo video"})["status"])
    print("reset: key change:", job("/admin/rekey", {"note": "key change before recording"})["status"], flush=True)


def ffmpeg(*args):
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *args], check=True)


def duration(path) -> float:
    return float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of",
                                 "default=nw=1:nk=1", str(path)], capture_output=True, text=True).stdout)


async def main():
    if ARGS.voice:
        for n in LINES:
            if ARGS.only and not (Path(ARGS.voice) / f"{n:02d}.mp3").exists():
                continue
            f = Path(ARGS.voice) / f"{n:02d}.mp3"
            if not f.exists():
                raise SystemExit(f"missing voice file {f}")
            VOICE[n] = f
    if ARGS.reset:
        reset()
    if (OUT / "raw").exists():
        shutil.rmtree(OUT / "raw")
    OUT.mkdir(exist_ok=True)
    async with async_playwright() as p:
        browser = await p.chromium.launch(channel="chrome")
        parts = []
        for name, fn in [("1_stop", s_stop), ("2_cool", s_cool), ("3_correct", s_correct),
                         ("4_clear", s_clear), ("5_leak", s_leak)]:
            if ARGS.only and name not in ARGS.only.split(","):
                continue
            vid, keep, lines = await scene(browser, name, fn)
            parts.append((name, vid, keep, lines))
            print("recorded", name, flush=True)
        await browser.close()
    clips, timeline, offset = [], [], 0.0
    for name, vid, keep, lines in parts:
        out = OUT / "raw" / f"{name}.mp4"
        sel = "+".join(f"between(t,{a + 0.15:.2f},{b + 0.15:.2f})" for a, b in keep)
        ffmpeg("-i", str(vid), "-vf", f"select='{sel}',setpts=N/FRAME_RATE/TB", "-r", "30",
               "-an", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "18", str(out))
        clips.append(out)
        # where each caption appears in the joined video
        scale = duration(out) / sum(b - a for a, b in keep)
        for n, t in lines:
            before = 0.0
            for a, b in keep:
                if a <= t <= b:
                    timeline.append((n, round(offset + (before + t - a) * scale, 2)))
                    break
                before += b - a
        offset += duration(out)
    lst = OUT / "raw" / "list.txt"
    lst.write_text("".join(f"file '{c.as_posix()}'\n" for c in clips))
    final = Path(ARGS.out) if ARGS.out else OUT / "MuleSieve_demo.mp4"
    silent = OUT / "raw" / "joined.mp4"
    ffmpeg("-f", "concat", "-safe", "0", "-i", str(lst), "-c:v", "libx264", "-pix_fmt", "yuv420p",
           "-crf", "20", "-movflags", "+faststart", str(silent if VOICE else final))
    (OUT / "captions.json").write_text(json.dumps([{"line": n, "at_s": t, "text": LINES[n]} for n, t in timeline], indent=2))
    if VOICE:
        ins, chains = [], []
        for i, (n, t) in enumerate(timeline, start=1):
            ins += ["-i", str(VOICE[n])]
            chains.append(f"[{i}:a]adelay={int(t * 1000)}:all=1[a{i}]")
        mix = ";".join(chains) + ";" + "".join(f"[a{i}]" for i in range(1, len(timeline) + 1)) + \
            f"amix=inputs={len(timeline)}:normalize=0[aout]"
        ffmpeg("-i", str(silent), *ins, "-filter_complex", mix, "-map", "0:v", "-map", "[aout]",
               "-c:v", "copy", "-c:a", "aac", "-b:a", "192k", "-t", f"{duration(silent):.2f}",
               "-movflags", "+faststart", str(final))
    total = duration(final)
    print(f"wrote {final} ({total:.1f} s)" + ("  WARNING: over 60 s" if total > 60 else ""))
    for n, t in timeline:
        print(f"  {t:5.1f} s  line {n:2d}")


if __name__ == "__main__":
    asyncio.run(main())
