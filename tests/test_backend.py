"""Comprehensive unittest suite for klogg-next backend & HTTP API."""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from backend.highlighters import HighlighterStore
from backend.indexer import LogFileIndexer
from backend.sample_gen import generate_log
from backend.search import SearchJob
from backend.server import create_server


def _http_json(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestIndexer(unittest.TestCase):
    def test_checkpoint_random_access_and_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.log"
            lines = [f"2026-12-29T10:00:{i % 60:02d}Z INFO line-{i} café" for i in range(1200)]
            p.write_text("\n".join(lines), encoding="utf-8")  # No trailing newline

            idx = LogFileIndexer(p, "f1")
            idx.start()
            self.assertTrue(idx.wait_ready(10))
            try:
                self.assertEqual(idx.line_count, 1200)
                self.assertEqual(idx.encoding, "utf-8")
                chunk = idx.read_lines(995, 10)
                self.assertEqual(len(chunk), 10)
                self.assertEqual(chunk[0]["no"], 995)
                self.assertIn("line-995 café", chunk[0]["text"])
                self.assertIn("line-1004 café", chunk[-1]["text"])
                # Out of range returns tail slice cleanly
                end_chunk = idx.read_lines(1198, 20)
                self.assertEqual([r["no"] for r in end_chunk], [1198, 1199])
            finally:
                idx.close()

    def test_crlf_and_utf16_bom(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "u16.log"
            content = "alpha\r\nbeta\r\ngamma\r\ndelta\r\n"
            p.write_bytes(content.encode("utf-16"))  # writes BOM

            idx = LogFileIndexer(p, "u16")
            idx.start()
            self.assertTrue(idx.wait_ready(10))
            try:
                self.assertTrue(idx.encoding.startswith("utf-16"))
                rows = idx.read_lines(0, 10)
                self.assertEqual([r["text"] for r in rows], ["alpha", "beta", "gamma", "delta"])
            finally:
                idx.close()

    def test_live_append_and_truncation_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "live.log"
            p.write_text("line-0\nline-1\nline-2\n", encoding="utf-8")

            idx = LogFileIndexer(p, "live")
            idx.start()
            self.assertTrue(idx.wait_ready(10))
            try:
                self.assertEqual(idx.line_count, 3)
                rev0 = idx.revision

                with p.open("a", encoding="utf-8") as fh:
                    fh.write("line-3\nline-4\n")
                deadline = time.time() + 4.0
                while idx.line_count < 5 and time.time() < deadline:
                    time.sleep(0.05)
                self.assertEqual(idx.line_count, 5)
                self.assertEqual(idx.read_lines(3, 2)[1]["text"], "line-4")

                # Truncate & rewrite with different header -> rotation reset
                p.write_text("fresh-0\nfresh-1\n", encoding="utf-8")
                deadline = time.time() + 4.0
                while (idx.revision == rev0 or idx.line_count != 2) and time.time() < deadline:
                    time.sleep(0.05)
                self.assertGreater(idx.revision, rev0)
                self.assertEqual(idx.line_count, 2)
                self.assertEqual(idx.read_lines(0, 1)[0]["text"], "fresh-0")
            finally:
                idx.close()

    def test_bookmarks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bm.log"
            p.write_text("a\nb\nc\nd\n", encoding="utf-8")
            idx = LogFileIndexer(p, "bm")
            idx.start()
            self.assertTrue(idx.wait_ready(10))
            try:
                self.assertEqual(idx.toggle_bookmark(2), [2])
                self.assertEqual(idx.toggle_bookmark(0), [0, 2])
                self.assertEqual(idx.toggle_bookmark(2), [0])
            finally:
                idx.close()


class TestSearch(unittest.TestCase):
    def test_boolean_regex_and_histogram_and_nearest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "search.log"
            rows = [
                "INFO server started",
                "ERROR connection refused db-1",
                "ERROR healthcheck failed",
                "WARN slow query timeout",
                "ERROR upstream timeout api-gateway",
                "DEBUG ok",
                "ERROR timeout healthcheck",
            ]
            p.write_text("\n".join(rows) + "\n", encoding="utf-8")
            idx = LogFileIndexer(p, "sfile")
            idx.start()
            self.assertTrue(idx.wait_ready(10))
            try:
                job = SearchJob(
                    "j1",
                    idx,
                    "ERROR AND (refused OR timeout) AND NOT healthcheck",
                    regex=True,
                    case_sensitive=False,
                    boolean=True,
                    buckets=16,
                )
                self.assertTrue(job.wait(10))
                st = job.status_dict()
                self.assertIsNone(st["error"])
                self.assertEqual(st["match_count"], 2)
                self.assertEqual(len(st["histogram"]), 16)
                matches = job.read_matches(0, 10)
                self.assertEqual([m["no"] for m in matches], [1, 4])
                self.assertEqual(job.nearest_match(2, "next")["no"], 4)
                self.assertEqual(job.nearest_match(3, "prev")["no"], 1)
                self.assertFalse(job.nearest_match(5, "next")["found"])
                self.assertGreaterEqual(len(st["highlight_terms"]), 1)
            finally:
                idx.close()

    def test_invalid_regex_reports_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.log"
            p.write_text("hello world\n", encoding="utf-8")
            idx = LogFileIndexer(p, "bad")
            idx.start()
            self.assertTrue(idx.wait_ready(10))
            try:
                job = SearchJob("jbad", idx, "[unclosed", regex=True, boolean=False)
                self.assertTrue(job.wait(5))
                self.assertIsNotNone(job.status_dict()["error"])
                self.assertEqual(job.status_dict()["match_count"], 0)
            finally:
                idx.close()

    def test_incremental_tail_search(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "inc.log"
            p.write_text("INFO ok\nERROR one\n", encoding="utf-8")
            idx = LogFileIndexer(p, "inc")
            idx.start()
            self.assertTrue(idx.wait_ready(10))
            try:
                job = SearchJob("jinc", idx, "ERROR", regex=False, boolean=False)
                self.assertTrue(job.wait(10))
                self.assertEqual(job.status_dict()["match_count"], 1)

                with p.open("a", encoding="utf-8") as fh:
                    fh.write("INFO fine\nERROR two\n")
                deadline = time.time() + 4.0
                while idx.line_count < 4 and time.time() < deadline:
                    time.sleep(0.05)
                job.notify_appended()
                self.assertTrue(job.wait(5))
                self.assertEqual(job.status_dict()["match_count"], 2)
                self.assertEqual([m["no"] for m in job.read_matches(0, 10)], [1, 3])
            finally:
                idx.close()


class TestHighlighters(unittest.TestCase):
    def test_persist_and_validate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "highlighters.json"
            store = HighlighterStore(cfg)
            defaults = store.get_rules()
            self.assertGreaterEqual(len(defaults), 5)

            custom = [
                {
                    "id": "r1",
                    "name": "Custom",
                    "pattern": r"FOO\d+",
                    "case_sensitive": False,
                    "enabled": True,
                    "color": "#38bdf8",
                    "background": "",
                    "bold": True,
                    "whole_line": False,
                }
            ]
            store.set_rules(custom)
            self.assertTrue(cfg.exists())

            reloaded = HighlighterStore(cfg)
            self.assertEqual(len(reloaded.get_rules()), 1)
            self.assertEqual(reloaded.get_rules()[0]["name"], "Custom")

            with self.assertRaises(ValueError):
                store.set_rules([{**custom[0], "pattern": "(bad["}])


class TestServerAPI(unittest.TestCase):
    def test_end_to_end_http_flow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "demo.log"
            generate_log(log_path, lines=500, seed=7)

            server, state = create_server(host="127.0.0.1", port=0, config_dir=Path(td))
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                code, health = _http_json(f"{base}/api/health")
                self.assertEqual(code, 200)
                self.assertEqual(health["status"], "ok")

                code, opened = _http_json(f"{base}/api/files/open", "POST", {"path": str(log_path)})
                self.assertEqual(code, 200)
                fid = opened["file"]["id"]
                idx = state.get_file(fid)
                assert idx is not None
                self.assertTrue(idx.wait_ready(10))

                code, lines_res = _http_json(f"{base}/api/files/{fid}/lines?start=0&count=5")
                self.assertEqual(code, 200)
                self.assertEqual(len(lines_res["lines"]), 5)

                code, search_res = _http_json(
                    f"{base}/api/files/{fid}/search",
                    "POST",
                    {"query": "ERROR AND NOT healthcheck", "regex": True, "boolean": True, "buckets": 40},
                )
                self.assertEqual(code, 200)
                sid = search_res["search"]["id"]
                job = state.get_search(fid, sid)
                assert job is not None
                self.assertTrue(job.wait(10))

                code, matches_res = _http_json(f"{base}/api/files/{fid}/search/{sid}/lines?start=0&count=20")
                self.assertEqual(code, 200)
                self.assertGreater(matches_res["total"], 0)

                code, bm = _http_json(f"{base}/api/files/{fid}/bookmarks/toggle", "POST", {"line": 12})
                self.assertEqual(code, 200)
                self.assertEqual(bm["bookmarks"], [12])

                code, browse = _http_json(f"{base}/api/files/browse", "POST", {"path": td})
                self.assertEqual(code, 200)
                self.assertTrue(any(e["name"] == "demo.log" for e in browse["entries"]))

                # Static frontend check
                with urlopen(f"{base}/", timeout=5) as resp:
                    html = resp.read().decode("utf-8")
                    self.assertIn("CyberTrace", html)

                code, _ = _http_json(f"{base}/api/files/{fid}", "DELETE")
                self.assertEqual(code, 200)
            finally:
                state.shutdown()
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()


class TestCyberTraceForensicsAndChat(unittest.TestCase):
    def test_incident_correlation_gaps_skew_and_chatbot(self) -> None:
        from backend.incident_gen import generate_incident_dataset

        with tempfile.TemporaryDirectory() as td:
            paths = generate_incident_dataset(Path(td) / "incident", noise_per_file=200)
            self.assertEqual(len(paths), 6)

            server, state = create_server(host="127.0.0.1", port=0, config_dir=Path(td))
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                for p in paths:
                    code, _ = _http_json(f"{base}/api/files/open", "POST", {"path": str(p)})
                    self.assertEqual(code, 200)
                for idx in list(state.files.values()):
                    self.assertTrue(idx.wait_ready(10))

                code, analysis = _http_json(f"{base}/api/forensics/analyze?refresh=1")
                self.assertEqual(code, 200)
                summary = analysis["summary"]
                self.assertEqual(summary["files_analyzed"], 6)
                self.assertEqual(summary["log_types_covered"], 6)
                self.assertEqual(len(analysis["pillars"]), 5)
                self.assertGreater(summary["noise_filtered"], 0)
                self.assertGreater(summary["suspicious_events"], 5)
                self.assertGreaterEqual(summary["missing_record_alerts"], 2)  # TIME_GAP + SEQ_JUMP + LOG_TAMPER
                self.assertTrue(summary["clock_skew_detected"])
                self.assertGreaterEqual(len(analysis["claims"]), 4)

                # Test browser file upload endpoint + auto-classification
                import base64
                sample_b64 = base64.b64encode(b"2026-12-29T10:00:00Z ERROR [fw] src=10.0.0.2 dst=185.220.101.42 dpt=4444 bytes=9000000\n").decode("ascii")
                code, up = _http_json(f"{base}/api/files/upload", "POST", {"filename": "laptop_fw.log", "content_base64": sample_b64})
                self.assertEqual(code, 200)
                self.assertEqual(up["file"]["log_type"], "network")

                # Chatbot answers with citations!
                for q in ("What happened?", "How did the attacker get in?", "Are any records missing?", "Check clock skew", "185.220.101.42"):
                    code, reply = _http_json(f"{base}/api/chat", "POST", {"question": q})
                    self.assertEqual(code, 200)
                    self.assertTrue(len(reply["answer"]) > 20)
                    if q in ("What happened?", "How did the attacker get in?", "Are any records missing?", "185.220.101.42"):
                        self.assertGreater(len(reply["citations"]), 0)

                # Report JSON data + HTML + Markdown exports
                code, rep_json = _http_json(f"{base}/api/forensics/report/data?use_llm=0")
                self.assertEqual(code, 200)
                self.assertEqual(len(rep_json["pillars"]), 5)
                self.assertGreater(len(rep_json["sus_reports"]), 0)

                with urlopen(f"{base}/api/forensics/report?format=html&use_llm=0", timeout=10) as resp:
                    html_doc = resp.read().decode("utf-8")
                    self.assertIn("CyberTrace", html_doc)
                    self.assertIn("#FAF5EC", html_doc)
                    self.assertIn("Sus Report #1", html_doc)

                with urlopen(f"{base}/api/forensics/report?format=md&use_llm=0", timeout=10) as resp:
                    md = resp.read().decode("utf-8")
                    self.assertIn("CyberTrace", md)
                    self.assertIn("5-Pillar Hackathon Problem Scorecard", md)
                    self.assertIn("Sus Report #1", md)
                    self.assertIn("Why It Is Suspicious:", md)
                    self.assertIn("What To Do Next:", md)
                    self.assertIn("Claim Ledger", md)
                    self.assertIn("Missing Records", md)
                    self.assertIn("Why this is suspicious:", md)
            finally:
                state.shutdown()
                server.shutdown()
                server.server_close()


class TestWindowsTsvAndLLM(unittest.TestCase):
    def test_windows_event_viewer_tsv_parsing(self) -> None:
        from backend.forensics import parse_line_to_event

        line = 'Warning\t29-12-2026 15:05:18\tMicrosoft-Windows-DistributedCOM\t10016\tNone\t"Permission denied to the user Simba\\kaushik SID (S-1-5-21)"'
        ev = parse_line_to_event(
            file_id="w1",
            file_name="mylogs.txt",
            line_no=1,
            raw_line=line,
            fallback_year=2026,
            event_counter=1,
        )
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev.source_format, "windows_tsv")
        self.assertEqual(ev.severity, "WARN")
        self.assertEqual(ev.host, "Microsoft-Windows-DistributedCOM")
        self.assertEqual(ev.user, r"Simba\kaushik")
        self.assertEqual(ev.seq, 10016)
        self.assertTrue(ev.time_utc.startswith("2026-12-29T15:05:18"))

    def test_llm_status_and_config_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            server, state = create_server(host="127.0.0.1", port=0, config_dir=Path(td))
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                code, st = _http_json(f"{base}/api/llm/status")
                self.assertEqual(code, 200)
                self.assertIn("active_provider", st)
                code, saved = _http_json(f"{base}/api/llm/config", "POST", {"provider": "offline", "model": ""})
                self.assertEqual(code, 200)
                self.assertEqual(saved["active_provider"], "offline")
            finally:
                state.shutdown()
                server.shutdown()
                server.server_close()
