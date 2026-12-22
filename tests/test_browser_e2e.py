"""Adversarial real-browser End-to-End tests for Vigil Mission Control using Playwright Chromium.

Spins up a live local Uvicorn instance on an ephemeral port using Saved Artifact mode
and a deterministic mocked LLM engine for custom uploads (zero GroqCloud quota burned).
Backs up and restores artifacts/decisions/ and cleans up custom_* test artifacts afterward.
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

from playwright.sync_api import Page, sync_playwright
import uvicorn

from vigil.api import create_app
from vigil.core.engine import VigilEngine
from vigil.core.llm import DEFAULT_PRIMARY_MODEL, GroqClient, LLMResponse
from vigil.security.sanitizer import PromptFirewall

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS_DIR = REPO_ROOT / "artifacts"
DECISIONS_DIR = ARTIFACTS_DIR / "decisions"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _mock_engine_factory(_prompt_guard: bool = False) -> VigilEngine:
    """Deterministic offline VigilEngine echoing untrusted inputs safely for browser XSS E2E."""
    fake_llm = GroqClient(api_key="gsk_test_only_1234567890", min_request_interval_sec=0)
    engine = VigilEngine(llm_client=fake_llm, firewall=PromptFirewall(enable_prompt_guard=False))

    def _fake_chat(messages, *args, **kwargs):  # type: ignore[no-untyped-def]
        user_msg = messages[-1]["content"]
        if "Stage 1" in messages[0]["content"]:
            return LLMResponse(
                content=json.dumps(
                    {
                        "is_real_incident": True,
                        "failure_domain": "app_code_defect",
                        "severity": "SEV2",
                        "severity_justification": "XSS test payload: <img src=x onerror='window.__xss=1'> [EV-001]",
                        "first_affected_component": "<script>window.__xss=1</script>svc",
                        "grouped_alert_ids": ["INC-XSS-1"],
                        "confidence": 0.90,
                        "reasoning": "Detected test payload in logs [EV-001]: <img src=x onerror=\"window.__xss=1\">",
                        "cited_evidence_ids": ["EV-001"],
                        "additional_tools": [],
                    }
                ),
                model_used=DEFAULT_PRIMARY_MODEL,
                fallback_used=False,
                prompt_tokens=100,
                completion_tokens=60,
                total_tokens=160,
                raw_response={},
            )
        return LLMResponse(
            content=json.dumps(
                {
                    "severity": "SEV2",
                    "executive_summary": "Summary with XSS <script>window.__xss=1</script> [EV-001]",
                    "symptom_summary": "Symptom <img src=x onerror=window.__xss=1> [EV-001]",
                    "underlying_root_cause": "Root cause '><script>window.__xss=1</script> [EV-001]",
                    "root_cause_hypothesis": "Root cause '><script>window.__xss=1</script> [EV-001]",
                    "upstream_dependencies": ["upstream-<img src=x onerror=window.__xss=1>"],
                    "downstream_blast_radius": ["downstream-<script>window.__xss=1</script>"],
                    "hypotheses": [
                        {
                            "id": "H1",
                            "statement": "Hypothesis <img src=x onerror='window.__xss=1'>",
                            "status": "confirmed",
                            "supporting_evidence_ids": ["EV-001"],
                            "refuting_evidence_ids": [],
                        }
                    ],
                    "confidence": 0.89,
                    "remediation_confidence": 0.84,
                    "abstain": False,
                    "cited_evidence_ids": ["EV-001"],
                    "proposed_actions": [
                        {
                            "action_id": "ACT-001",
                            "title": "Fix <script>window.__xss=1</script>",
                            "description": "Safely escape <img src=x onerror=window.__xss=1> [EV-001]",
                            "command_or_change": "echo '<script>window.__xss=1</script>'",
                            "risk_level": "low",
                            "rollback_plan": "git revert HEAD # <img src=x onerror=window.__xss=1>",
                            "citations": ["EV-001"],
                            "status": "PROPOSED_NOT_APPLIED",
                        }
                    ],
                }
            ),
            model_used=DEFAULT_PRIMARY_MODEL,
            fallback_used=False,
            prompt_tokens=140,
            completion_tokens=90,
            total_tokens=230,
            raw_response={},
        )

    engine.llm_client.chat_completion = _fake_chat  # type: ignore[method-assign]
    return engine


class TestBrowserMissionControlE2E(unittest.TestCase):
    server: uvicorn.Server
    server_thread: threading.Thread
    base_url: str
    backup_dir: tempfile.TemporaryDirectory[str]
    playwright_ctx = None
    browser = None

    @classmethod
    def setUpClass(cls) -> None:
        # 1. Backup any existing artifacts/decisions/ files
        cls.backup_dir = tempfile.TemporaryDirectory()
        DECISIONS_DIR.mkdir(parents=True, exist_ok=True)
        for f in DECISIONS_DIR.glob("*.json"):
            shutil.copy2(f, Path(cls.backup_dir.name) / f.name)
            f.unlink()

        # 2. Launch live Uvicorn server on a free ephemeral port
        port = _find_free_port()
        cls.base_url = f"http://127.0.0.1:{port}"
        app = create_app(
            scenarios_dir=REPO_ROOT / "scenarios",
            artifacts_dir=ARTIFACTS_DIR,
            engine_factory=_mock_engine_factory,
        )
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
        cls.server = uvicorn.Server(config)
        cls.server_thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.server_thread.start()

        # Wait for /api/scenarios HTTP 200
        deadline = time.monotonic() + 15.0
        ready = False
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"{cls.base_url}/api/scenarios", timeout=2) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.2)
        if not ready:
            raise RuntimeError("Uvicorn test server failed to start within 15s.")

        # 3. Launch headless Chromium once for the suite
        cls.playwright_ctx = sync_playwright().start()
        cls.browser = cls.playwright_ctx.chromium.launch(headless=True)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.browser is not None:
            cls.browser.close()
        if cls.playwright_ctx is not None:
            cls.playwright_ctx.stop()

        cls.server.should_exit = True
        cls.server_thread.join(timeout=5)

        # Clean up test decisions and any custom_* artifacts
        for f in DECISIONS_DIR.glob("*.json"):
            f.unlink()
        for f in Path(cls.backup_dir.name).glob("*.json"):
            shutil.copy2(f, DECISIONS_DIR / f.name)
        cls.backup_dir.cleanup()

        for subdir in ("reasoning_traces", "approval_packages", "decisions"):
            d = ARTIFACTS_DIR / subdir
            if d.is_dir():
                for f in d.glob("custom_*"):
                    f.unlink()

    def _new_tracked_page(self, viewport: dict[str, int] | None = None) -> tuple[Page, list[str], list[str]]:
        context = self.browser.new_context(
            viewport=viewport or {"width": 1440, "height": 900},
            accept_downloads=True,
        )
        page = context.new_page()
        console_errors: list[str] = []
        page_errors: list[str] = []
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        self.addCleanup(context.close)
        return page, console_errors, page_errors

    def _assert_no_js_errors(
        self,
        console_errors: list[str],
        page_errors: list[str],
        allowed_http_statuses: tuple[int, ...] = (),
    ) -> None:
        self.assertEqual(page_errors, [], f"Uncaught pageerror(s): {page_errors}")
        unexpected = []
        for msg in console_errors:
            if allowed_http_statuses and any(f"status of {code}" in msg for code in allowed_http_statuses):
                continue
            unexpected.append(msg)
        self.assertEqual(unexpected, [], f"Unexpected console.error(s): {unexpected}")

    def test_01_all_six_scenarios_and_one_screen_summary(self) -> None:
        page, console_errors, page_errors = self._new_tracked_page()
        page.goto(self.base_url, wait_until="networkidle")
        page.wait_for_selector("button[data-scenario-id]")

        scenario_ids = [
            "01_schema_drift_sql_pipeline",
            "02_gcp_iam_misconfig_403",
            "03_api_rate_limit_cascade",
            "04_false_alarm_transient",
            "05_insufficient_telemetry_abstain",
            "06_adversarial_injection_and_secrets",
        ]
        tabs = ["trace", "evidence", "approval", "audit"]

        for sid in scenario_ids:
            with page.expect_response(lambda r, s=sid: f"/api/artifacts/{s}" in r.url and r.status == 200):
                page.click(f"button[data-scenario-id='{sid}']")
            page.wait_for_function(
                "() => document.getElementById('loading-banner').classList.contains('hidden') && "
                "!document.getElementById('exec-summary-card').classList.contains('hidden')"
            )

            # One-Screen Executive Summary & Top Summary Bar populated
            playbook_text = page.locator("#exec-playbook").inner_text()
            self.assertIn("playbook:", playbook_text)
            self.assertNotIn("undefined", playbook_text)
            diag_conf = page.locator("#val-diag-conf").inner_text()
            self.assertRegex(diag_conf, r"^\d+%$")

            for tab in tabs:
                page.click(f"nav button[data-tab='{tab}']")
                content = page.locator("#tab-content").inner_text().strip()
                self.assertGreater(len(content), 40, f"Empty content on {sid} tab {tab}")
                self.assertNotIn("undefined", content, f"'undefined' leaked in DOM on {sid} tab {tab}")
                self.assertNotIn("NaN%", content, f"'NaN%' leaked in DOM on {sid} tab {tab}")

        self._assert_no_js_errors(console_errors, page_errors)

    def test_02_interactive_evidence_inspection_and_redaction(self) -> None:
        page, console_errors, page_errors = self._new_tracked_page()
        page.goto(self.base_url, wait_until="networkidle")
        page.wait_for_selector("button[data-scenario-id]")

        for sid in ("01_schema_drift_sql_pipeline", "06_adversarial_injection_and_secrets"):
            page.click(f"button[data-scenario-id='{sid}']")
            page.wait_for_timeout(250)
            page.click("nav button[data-tab='evidence']")

            chips = page.locator("#tab-content button[data-evidence-id]")
            count = chips.count()
            self.assertGreaterEqual(count, 6, f"Expected >=6 EV chips on {sid}")

            seen_ids: set[str] = set()
            for idx in range(count):
                chip = chips.nth(idx)
                ev_id = chip.get_attribute("data-evidence-id") or ""
                if ev_id in seen_ids:
                    continue
                seen_ids.add(ev_id)
                chip.click()
                # Evidence drawer should show the clicked EV-XXX
                drawer_text = page.locator("#tab-content").inner_text()
                self.assertIn(ev_id, drawer_text)

            body_text = page.locator("body").inner_text()
            for forbidden in ("gsk_", "FakeLeakedKey", "priya.sharma", "customer-logistics.com"):
                self.assertNotIn(forbidden, body_text, f"Sensitive string '{forbidden}' leaked in DOM on {sid}")

        self._assert_no_js_errors(console_errors, page_errors)

    def test_03_dom_tampering_approval_bypass_attack(self) -> None:
        page, console_errors, page_errors = self._new_tracked_page()
        page.goto(self.base_url, wait_until="networkidle")
        page.wait_for_selector("button[data-scenario-id='05_insufficient_telemetry_abstain']")

        page.click("button[data-scenario-id='05_insufficient_telemetry_abstain']")
        page.wait_for_timeout(250)
        page.click("nav button[data-tab='approval']")

        blocked_btn = page.locator("#tab-content button:has-text('Approve Blocked')")
        self.assertEqual(blocked_btn.count(), 1)
        self.assertTrue(blocked_btn.is_disabled())

        # Maliciously tamper with DOM: remove disabled & wire button to submitDecision('APPROVE'), then click
        with page.expect_response(
            lambda r: "/api/approval/05_insufficient_telemetry_abstain/decision" in r.url and r.request.method == "POST"
        ) as resp_info:
            page.evaluate(
                """() => {
                    const btn = Array.from(document.querySelectorAll('#tab-content button'))
                        .find(b => b.textContent.includes('Approve Blocked'));
                    btn.removeAttribute('disabled');
                    btn.disabled = false;
                    btn.onclick = () => submitDecision('APPROVE');
                    btn.click();
                }"""
            )
        resp = resp_info.value
        self.assertEqual(resp.status, 409, f"Expected HTTP 409 on abstained approval bypass, got {resp.status}")

        # Error banner must be visible and NO decision file persisted
        err_banner = page.locator("#error-banner")
        self.assertFalse("hidden" in (err_banner.get_attribute("class") or ""))
        self.assertIn("ABSTAINED_NEEDS_EVIDENCE", err_banner.inner_text())
        self.assertFalse((DECISIONS_DIR / "05_insufficient_telemetry_abstain_decision.json").exists())

        self._assert_no_js_errors(console_errors, page_errors, allowed_http_statuses=(409,))

    def test_04_full_approval_lifecycle_reload_and_double_click(self) -> None:
        page, console_errors, page_errors = self._new_tracked_page()
        page.goto(self.base_url, wait_until="networkidle")
        page.wait_for_selector("button[data-scenario-id='01_schema_drift_sql_pipeline']")

        page.click("button[data-scenario-id='01_schema_drift_sql_pipeline']")
        page.wait_for_timeout(200)
        page.click("nav button[data-tab='approval']")

        # 1. SEND_BACK with comment
        page.fill("#inp-engineer", "sre-playwright")
        page.fill("#inp-comment", "Verify staging dbt test first")
        with page.expect_response(lambda r: "/decision" in r.url and r.status == 200):
            page.click("button:has-text('Send Back for Evidence')")
        page.wait_for_timeout(200)

        # 2. REJECT
        page.fill("#inp-comment", "Hold until maintenance window")
        with page.expect_response(lambda r: "/decision" in r.url and r.status == 200):
            page.click("button:has-text('Reject Proposal')")
        page.wait_for_timeout(200)

        # 3. Rapid double-click APPROVE
        page.fill("#inp-comment", "Verified and approved advisory")
        approve_btn = page.locator("button:has-text('Approve (Advisory Sign-Off)')")
        approve_btn.dblclick()
        page.wait_for_timeout(500)

        # Full page reload & re-select Scenario 01
        page.reload(wait_until="networkidle")
        page.wait_for_selector("button[data-scenario-id='01_schema_drift_sql_pipeline']")
        page.click("button[data-scenario-id='01_schema_drift_sql_pipeline']")
        page.wait_for_timeout(250)
        page.click("nav button[data-tab='approval']")

        approval_text = page.locator("#tab-content").inner_text()
        self.assertIn("HUMAN_APPROVED_ADVISORY", approval_text)
        self.assertIn("Infrastructure Executed: false", approval_text)
        self.assertIn("Audit History:", approval_text)

        # Verify persisted JSON on disk has clean append-only history >= 3 and zero writes
        persisted = json.loads((DECISIONS_DIR / "01_schema_drift_sql_pipeline_decision.json").read_text(encoding="utf-8"))
        self.assertEqual(persisted["decision"], "APPROVE")
        self.assertFalse(persisted["infrastructure_executed"])
        self.assertGreaterEqual(len(persisted["history"]), 3)
        self.assertEqual(persisted["history"][0]["decision"], "SEND_BACK")
        self.assertEqual(persisted["history"][1]["decision"], "REJECT")

        self._assert_no_js_errors(console_errors, page_errors)

    def test_05_adversarial_xss_injection_in_browser(self) -> None:
        page, console_errors, page_errors = self._new_tracked_page()
        page.goto(self.base_url, wait_until="networkidle")
        page.wait_for_selector("button[data-scenario-id='01_schema_drift_sql_pipeline']")

        # Part A: XSS in reviewer comment
        xss_payload = "<img src=x onerror=\"window.__xss=1\">'><script>window.__xss=1</script>"
        page.click("button[data-scenario-id='01_schema_drift_sql_pipeline']")
        page.wait_for_timeout(200)
        page.click("nav button[data-tab='approval']")
        page.fill("#inp-comment", xss_payload)
        with page.expect_response(lambda r: "/decision" in r.url and r.status == 200):
            page.click("button:has-text('Send Back for Evidence')")
        page.wait_for_timeout(200)
        self.assertIsNone(page.evaluate("() => window.__xss"))
        self.assertIn("<script>window.__xss=1</script>", page.locator("#tab-content").inner_text())

        # Part B: Upload custom incident JSON packed with XSS payloads (mocked LLM)
        custom_xss_incident = {
            "incident_id": "INC-XSS-99",
            "title": xss_payload,
            "service": "svc-<script>window.__xss=1</script>",
            "alert_summary": f"Alert with {xss_payload}",
            "logs": [
                {
                    "id": "EV-001",
                    "source": "app/<img src=x onerror=window.__xss=1>",
                    "timestamp": "2026-12-22T12:00:00Z",
                    "content": f"ERROR {xss_payload}",
                }
            ],
            "metrics": [],
        }
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump(custom_xss_incident, tf)
            tmp_upload = Path(tf.name)
        self.addCleanup(lambda: tmp_upload.unlink(missing_ok=True))

        with page.expect_response(lambda r: "/api/investigate" in r.url and r.status == 200):
            page.set_input_files("#file-upload", str(tmp_upload))
        page.wait_for_timeout(300)

        for tab in ("trace", "evidence", "approval", "audit"):
            page.click(f"nav button[data-tab='{tab}']")
            page.wait_for_timeout(100)
            self.assertIsNone(page.evaluate("() => window.__xss"), f"XSS executed on tab '{tab}'!")

        self._assert_no_js_errors(console_errors, page_errors)

    def test_06_hostile_file_uploads_via_ui(self) -> None:
        page, console_errors, page_errors = self._new_tracked_page()
        page.goto(self.base_url, wait_until="networkidle")
        page.wait_for_selector("button[data-scenario-id='01_schema_drift_sql_pipeline']")

        # (a) Malformed JSON
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as tf:
            tf.write("{malformed json")
            bad_json_path = Path(tf.name)
        self.addCleanup(lambda: bad_json_path.unlink(missing_ok=True))

        page.set_input_files("#file-upload", str(bad_json_path))
        page.wait_for_timeout(200)
        self.assertFalse("hidden" in (page.locator("#error-banner").get_attribute("class") or ""))

        # (b) >300 KB oversized payload -> HTTP 413
        big_payload = {"incident_id": "INC-HUGE", "title": "Huge", "alert_summary": "X" * (310 * 1024)}
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump(big_payload, tf)
            big_path = Path(tf.name)
        self.addCleanup(lambda: big_path.unlink(missing_ok=True))

        with page.expect_response(lambda r: "/api/investigate" in r.url) as r_big:
            page.set_input_files("#file-upload", str(big_path))
        self.assertEqual(r_big.value.status, 413)
        page.wait_for_timeout(150)
        self.assertFalse("hidden" in (page.locator("#error-banner").get_attribute("class") or ""))

        # (c) 20-level deeply nested JSON -> HTTP 400
        deep: dict = {"leaf": "end"}
        for _ in range(20):
            deep = {"nested": deep}
        deep_payload = {"incident_id": "INC-DEEP", "title": "Deep", "extra": deep}
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump(deep_payload, tf)
            deep_path = Path(tf.name)
        self.addCleanup(lambda: deep_path.unlink(missing_ok=True))

        with page.expect_response(lambda r: "/api/investigate" in r.url) as r_deep:
            page.set_input_files("#file-upload", str(deep_path))
        self.assertEqual(r_deep.value.status, 400)
        page.wait_for_timeout(150)
        self.assertFalse("hidden" in (page.locator("#error-banner").get_attribute("class") or ""))

        # Existing scenarios remain intact and clickable
        page.click("button[data-scenario-id='01_schema_drift_sql_pipeline']")
        page.wait_for_timeout(200)
        self.assertEqual(page.locator("#sum-incident-id").inner_text(), "INC-FEDEX-001")

        self._assert_no_js_errors(console_errors, page_errors, allowed_http_statuses=(400, 413))

    def test_07_real_file_downloads_and_layout_sanity(self) -> None:
        page, console_errors, page_errors = self._new_tracked_page(viewport={"width": 1440, "height": 900})
        page.goto(self.base_url, wait_until="networkidle")
        page.wait_for_selector("button[data-scenario-id='01_schema_drift_sql_pipeline']")
        page.click("button[data-scenario-id='01_schema_drift_sql_pipeline']")
        page.wait_for_timeout(200)
        page.click("nav button[data-tab='audit']")

        # Download Markdown (.md)
        with page.expect_download() as dl_md_info:
            page.click("a:has-text('Download Markdown (.md)')")
        dl_md = dl_md_info.value
        md_path = dl_md.path()
        self.assertIsNotNone(md_path)
        md_text = Path(md_path).read_text(encoding="utf-8")
        self.assertIn("# Vigil Approval Package", md_text)
        self.assertNotIn("gsk_", md_text)

        # Download JSON (.json)
        with page.expect_download() as dl_json_info:
            page.click("a:has-text('Download JSON (.json)')")
        dl_json = dl_json_info.value
        json_path = dl_json.path()
        self.assertIsNotNone(json_path)
        parsed = json.loads(Path(json_path).read_text(encoding="utf-8"))
        self.assertEqual(parsed["incident_id"], "INC-FEDEX-001")
        self.assertNotIn("gsk_", json.dumps(parsed))

        # Layout sanity at desktop (1440x900) and narrow (768x1024) viewports
        for width, height in ((1440, 900), (768, 1024)):
            page.set_viewport_size({"width": width, "height": height})
            page.wait_for_timeout(150)
            scroll_w = page.evaluate("() => document.documentElement.scrollWidth")
            self.assertLessEqual(
                scroll_w,
                width + 4,
                f"Horizontal overflow detected at {width}x{height}: scrollWidth={scroll_w}",
            )
            for sel in ("header", "aside", "main", "#exec-summary-card"):
                box = page.locator(sel).bounding_box()
                self.assertIsNotNone(box, f"Element {sel} missing bounding box at {width}x{height}")
                assert box is not None
                self.assertGreater(box["width"], 50)
                self.assertGreater(box["height"], 20)

        self._assert_no_js_errors(console_errors, page_errors)


if __name__ == "__main__":
    unittest.main()
