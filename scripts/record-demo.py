#!/usr/bin/env python3
"""Records live Playwright portfolio demo (MP4, GIF, and 3x 1280x720 screenshots) for Project 18."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

import requests
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = ROOT / "demo"
SHOT_DIR = DEMO_DIR / "screenshots"
VID_TMP = DEMO_DIR / "_raw_video"


def load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.strip().startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
    return env


def main() -> None:
    env = load_env()
    hub_url = f"http://127.0.0.1:{env.get('HUB_HOST_PORT', '8108')}"
    graf_url = f"http://127.0.0.1:{env.get('GRAFANA_HOST_PORT', '3010')}"
    n8n_url = f"http://127.0.0.1:{env.get('N8N_HOST_PORT', '5688')}"
    hdr = {"X-Access-Token": env["ACCESS_API_TOKEN"]}

    # Seed 2 fresh pending requests so Control UI displays live Approve/Deny action buttons
    tag = f"demo-{int(time.time())}"
    for res_id, name in [("k8s_prod_debug", "Elena Demo"), ("github_repo_write", "Marco Demo")]:
        requests.post(
            f"{n8n_url}/webhook/access-request",
            headers=hdr,
            json={
                "requester_email": f"{name.split()[0].lower()}.{tag}@company.local",
                "requester_name": name,
                "resource_id": res_id,
                "ttl": "4h",
                "justification": f"Live demo request for {res_id} ({tag})",
            },
            timeout=15,
        )

    SHOT_DIR.mkdir(parents=True, exist_ok=True)
    if VID_TMP.exists():
        shutil.rmtree(VID_TMP)
    VID_TMP.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as p:
        exe = os.getenv("PLAYWRIGHT_CHROME") or shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")
        browser = p.chromium.launch(headless=True, executable_path=exe) if exe else p.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1280, "height": 720},
            record_video_dir=str(VID_TMP),
            record_video_size={"width": 1280, "height": 720},
        )
        page = context.new_page()

        # 1. Control UI (with pending Approve/Deny + Active JIT Grants)
        page.goto(f"{hub_url}/", wait_until="networkidle", timeout=30000)
        page.wait_for_selector("#reqsBody tr", timeout=10000)
        page.wait_for_timeout(1500)
        page.screenshot(path=str(SHOT_DIR / "control-ui.png"))
        # Click one Approve button live in the demo video
        approve_btn = page.locator("#reqsBody button:has-text('Approve')").first
        if approve_btn.count() > 0:
            approve_btn.click()
            page.wait_for_timeout(1500)
        page.mouse.wheel(0, 340)
        page.wait_for_timeout(1200)
        page.mouse.wheel(0, -340)
        page.wait_for_timeout(800)

        # 2. Grafana login + access-approval-overview dashboard
        page.goto(f"{graf_url}/login", wait_until="networkidle", timeout=30000)
        page.wait_for_timeout(800)
        try:
            page.fill('input[name="user"]', env.get("GRAFANA_ADMIN_USER", "admin"))
            page.fill('input[name="password"]', env["GRAFANA_ADMIN_PASSWORD"])
            page.click('button[type="submit"]')
            page.wait_for_timeout(2500)
        except Exception:
            pass
        page.goto(f"{graf_url}/d/access-approval-overview?kiosk", wait_until="networkidle", timeout=30000)
        page.wait_for_timeout(3500)
        page.screenshot(path=str(SHOT_DIR / "grafana-dashboard.png"))
        page.mouse.wheel(0, 360)
        page.wait_for_timeout(1400)
        page.mouse.wheel(0, -360)
        page.wait_for_timeout(800)

        # 3. n8n setup/login + WF-03 canvas
        pw = env["N8N_OWNER_PASSWORD"]
        page.goto(f"{n8n_url}/", wait_until="networkidle", timeout=30000)
        page.wait_for_timeout(1500)
        if "setup" in page.url or page.locator("text=Set up owner account").count() > 0:
            try:
                page.fill('input[name="email"]', env["N8N_OWNER_EMAIL"])
                page.fill('input[name="firstName"]', "Jhaycee")
                page.fill('input[name="lastName"]', "Acain")
                page.fill('input[name="password"]', pw)
                page.click('button[type="submit"], button:has-text("Next")')
                page.wait_for_timeout(3000)
            except Exception:
                pass
        elif "signin" in page.url:
            try:
                page.fill('input[type="email"], input[name="emailOrLdapLoginId"]', env["N8N_OWNER_EMAIL"])
                page.fill('input[type="password"], input[name="password"]', env["N8N_OWNER_PASSWORD"])
                page.click('button[type="submit"]')
                page.wait_for_timeout(3000)
            except Exception:
                pass
        page.goto(f"{n8n_url}/workflow/access-wf-03", wait_until="networkidle", timeout=30000)
        page.wait_for_timeout(3500)
        # Dismiss any onboarding modal if present
        for sel in ['button:has-text("Skip")', 'button:has-text("Get started")', 'button[aria-label="Close"]']:
            try:
                if page.locator(sel).count() > 0:
                    page.locator(sel).first.click()
                    page.wait_for_timeout(600)
            except Exception:
                pass
        page.screenshot(path=str(SHOT_DIR / "n8n-workflow.png"))
        page.wait_for_timeout(1200)

        video_path = page.video.path() if page.video else None
        context.close()
        browser.close()

    if not video_path or not Path(video_path).exists():
        raise RuntimeError("Playwright did not produce a raw video file")

    mp4_out = DEMO_DIR / "demo.mp4"
    gif_out = DEMO_DIR / "demo.gif"
    subprocess.run(
        ["ffmpeg", "-y", "-i", str(video_path), "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "+faststart", "-crf", "23", str(mp4_out)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["ffmpeg", "-y", "-i", str(mp4_out), "-vf", "fps=6,scale=960:-1:flags=lanczos,split[s0][s1];[s0]palettegen[p];[s1][p]paletteuse", str(gif_out)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    shutil.rmtree(VID_TMP, ignore_errors=True)
    print(f"Generated {mp4_out} ({mp4_out.stat().st_size // 1024} KiB), {gif_out} ({gif_out.stat().st_size // 1024} KiB), and 3 screenshots")


if __name__ == "__main__":
    main()
