"""Render stage.html frame by frame (deterministic) and encode an MP4."""
import asyncio, shutil, subprocess, sys
from pathlib import Path
from playwright.async_api import async_playwright
HERE = Path(__file__).parent
FPS = 30
async def main():
    fr = HERE / "frames"
    if fr.exists(): shutil.rmtree(fr)
    fr.mkdir()
    async with async_playwright() as p:
        b = await p.chromium.launch(channel="chrome")
        pg = await b.new_page(viewport={"width": 1920, "height": 1080})
        await pg.goto((HERE / "stage.html").as_uri()); await pg.wait_for_timeout(800)
        dur = await pg.evaluate("DURATION")
        n = int(dur * FPS)
        for i in range(n):
            await pg.evaluate(f"seek({i / FPS})")
            await pg.screenshot(path=str(fr / f"f{i:05d}.jpg"), type="jpeg", quality=94)
            if i % 300 == 0: print("frame", i, "/", n, flush=True)
        await b.close()
    out = HERE / (sys.argv[1] if len(sys.argv) > 1 else "silent.mp4")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", str(fr / "f%05d.jpg"),
                    "-c:v", "libx264", "-preset", "slow", "-crf", "17", "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(out)], check=True)
    print("wrote", out)
asyncio.run(main())
