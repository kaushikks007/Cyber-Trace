"""Multi-threaded HTTP + SSE API server for CyberMind (CyberTrace)."""
from __future__ import annotations

import base64
import json
import mimetypes
import os
import queue
import re
import secrets
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .chatbot import LLMManager, answer_question
from .forensics import LOG_TYPES, analyze_open_files, classify_log_type
from .highlighters import HighlighterStore
from .incident_gen import generate_incident_dataset
from .indexer import LogFileIndexer
from .report import build_report_data, render_report_html, render_report_markdown
from .search import SearchJob

APP_VERSION = "3.0.0-cybermind"
PROJECT_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"
CONFIG_DIR = PROJECT_ROOT / "config"
UPLOADS_DIR = PROJECT_ROOT / "uploads"
ALLOWED_UPLOAD_EXTS = {".log", ".txt", ".json", ".jsonl", ".csv", ".tsv"}
MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB per uploaded log file

mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("application/javascript", ".mjs")
mimetypes.add_type("text/css", ".css")
mimetypes.add_type("image/svg+xml", ".svg")


class SSEHub:
    """Thread-safe publish/subscribe hub for per-file Server-Sent Events."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: dict[str, list[queue.Queue[tuple[str, dict[str, Any]]]]] = {}

    def subscribe(self, file_id: str) -> queue.Queue[tuple[str, dict[str, Any]]]:
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=64)
        with self._lock:
            self._subscribers.setdefault(file_id, []).append(q)
        return q

    def unsubscribe(self, file_id: str, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._lock:
            subs = self._subscribers.get(file_id)
            if not subs:
                return
            try:
                subs.remove(q)
            except ValueError:
                pass
            if not subs:
                self._subscribers.pop(file_id, None)

    def publish(self, file_id: str, event: str, payload: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subscribers.get(file_id, ()))
        for q in subs:
            try:
                q.put_nowait((event, payload))
            except queue.Full:
                # Drop oldest stale event so live clients stay fresh
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait((event, payload))
                except queue.Full:
                    pass


class AppState:
    """Holds open log file indexers, active search jobs, SSE hub, and highlighters."""

    def __init__(self, config_dir: Path | None = None) -> None:
        self._lock = threading.RLock()
        self.files: dict[str, LogFileIndexer] = {}
        self.path_to_id: dict[str, str] = {}
        self.searches: dict[str, dict[str, SearchJob]] = {}
        self.sse = SSEHub()
        cfg = (config_dir or CONFIG_DIR) / "highlighters.json"
        self.highlighters = HighlighterStore(cfg)
        self.llm = LLMManager((config_dir or CONFIG_DIR) / "llm.json")
        self.manual_offsets: dict[str, float] = {}
        self.file_log_types: dict[str, str] = {}
        self._last_analysis: dict[str, Any] | None = None
        self._analysis_sig: tuple[tuple[str, int, int, str], ...] = ()
        self._last_report: dict[str, Any] | None = None
        self._report_sig: tuple[tuple[str, int, int, str], ...] = ()

    def get_report_data(self, *, use_llm: bool = False) -> dict[str, Any]:
        analysis = self.get_analysis(force=False)
        with self._lock:
            sig = self._analysis_sig
            cached = self._last_report if self._report_sig == sig else None
        # Reuse cached LLM report instantly if analysis hasn't changed!
        if cached is not None and (not use_llm or cached.get("llm_used")):
            return cached
        if not use_llm and cached is not None:
            return cached
        report_data = build_report_data(analysis, llm_manager=self.llm, use_llm=use_llm)
        with self._lock:
            self._last_report = report_data
            self._report_sig = sig
        return report_data

    def set_file_log_type(self, file_id: str, log_type: str) -> str:
        clean = log_type.strip().lower()
        if clean not in LOG_TYPES:
            raise ValueError(f"Unknown log_type '{log_type}'. Expected one of: {', '.join(LOG_TYPES)}")
        with self._lock:
            self.file_log_types[file_id] = clean
            self._last_analysis = None
        return clean

    def save_uploaded_file(self, filename: str, content_bytes: bytes, log_type: str | None = None) -> dict[str, Any]:
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename).name).strip("._") or "uploaded.log"
        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_UPLOAD_EXTS:
            raise ValueError(f"Unsupported file type '{ext}'. Allowed: {', '.join(sorted(ALLOWED_UPLOAD_EXTS))}")
        if len(content_bytes) > MAX_UPLOAD_BYTES:
            raise ValueError("Uploaded file exceeds 50 MB limit.")

        UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
        dest = UPLOADS_DIR / f"{secrets.token_hex(4)}_{safe_name}"
        dest.write_bytes(content_bytes)

        sample_text = content_bytes[:8192].decode("utf-8", errors="ignore")
        detected_type = (log_type or "").strip().lower()
        if detected_type not in LOG_TYPES:
            detected_type = classify_log_type(safe_name, sample_text)

        indexer = self.open_file(str(dest))
        indexer.wait_ready(15.0)
        self.set_file_log_type(indexer.id, detected_type)
        status = indexer.status_dict()
        status["log_type"] = detected_type
        status["log_type_label"] = LOG_TYPES[detected_type]
        return status

    def get_analysis(self, *, force: bool = False, manual_offsets: dict[str, float] | None = None) -> dict[str, Any]:
        if manual_offsets is not None:
            with self._lock:
                self.manual_offsets.update({k: float(v) for k, v in manual_offsets.items()})
                force = True
        with self._lock:
            indexers = list(self.files.values())
            offsets = dict(self.manual_offsets)
            types = dict(self.file_log_types)
            sig = tuple(sorted((i.id, i.revision, i.line_count, types.get(i.id, "")) for i in indexers))
            if not force and self._last_analysis is not None and sig == self._analysis_sig:
                return self._last_analysis
        analysis = analyze_open_files(indexers, manual_offsets_sec=offsets, file_log_types=types)
        with self._lock:
            self._last_analysis = analysis
            self._analysis_sig = sig
            if self._report_sig != sig:
                self._last_report = None
        return analysis

    def load_demo_incident(self) -> list[dict[str, Any]]:
        paths = generate_incident_dataset()
        out: list[dict[str, Any]] = []
        for p in paths:
            idx = self.open_file(str(p))
            idx.wait_ready(10.0)
            sample = p.read_text(encoding="utf-8", errors="ignore")[:4096]
            lt = classify_log_type(p.name, sample)
            self.set_file_log_type(idx.id, lt)
            st = idx.status_dict()
            st["log_type"] = lt
            st["log_type_label"] = LOG_TYPES[lt]
            out.append(st)
        with self._lock:
            self._last_analysis = None
        return out

    def open_file(self, raw_path: str) -> LogFileIndexer:
        if not raw_path or not str(raw_path).strip():
            raise ValueError("File path is required.")
        path = Path(raw_path).expanduser().resolve()
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")
        if not path.is_file():
            raise ValueError(f"Path is not a file: {path}")

        norm = os.path.normcase(str(path))
        with self._lock:
            existing_id = self.path_to_id.get(norm)
            if existing_id and existing_id in self.files:
                return self.files[existing_id]

            file_id = secrets.token_hex(6)
            indexer = LogFileIndexer(
                path=path,
                file_id=file_id,
                on_change=self._on_file_change,
            )
            self.files[file_id] = indexer
            self.path_to_id[norm] = file_id
            self.searches[file_id] = {}

        indexer.start()
        return indexer

    def get_file(self, file_id: str) -> LogFileIndexer | None:
        with self._lock:
            return self.files.get(file_id)

    def list_files(self) -> list[dict[str, Any]]:
        with self._lock:
            indexers = list(self.files.values())
        return [idx.status_dict() for idx in indexers]

    def close_file(self, file_id: str) -> bool:
        with self._lock:
            indexer = self.files.pop(file_id, None)
            if indexer is None:
                return False
            norm = os.path.normcase(str(Path(indexer.path).resolve()))
            self.path_to_id.pop(norm, None)
            jobs = list(self.searches.pop(file_id, {}).values())
        for job in jobs:
            job.cancel()
        indexer.close()
        return True

    def start_search(
        self,
        file_id: str,
        *,
        query: str,
        regex: bool = True,
        case_sensitive: bool = False,
        whole_word: bool = False,
        boolean: bool = True,
        buckets: int = 120,
    ) -> SearchJob:
        indexer = self.get_file(file_id)
        if indexer is None:
            raise KeyError(f"Unknown file id: {file_id}")

        buckets = max(16, min(480, int(buckets)))
        search_id = secrets.token_hex(6)

        with self._lock:
            # Cancel prior active searches for this tab to keep CPU crisp
            old_jobs = list(self.searches.get(file_id, {}).values())
            for old in old_jobs:
                old.cancel()
            job = SearchJob(
                search_id=search_id,
                indexer=indexer,
                query=query,
                regex=regex,
                case_sensitive=case_sensitive,
                whole_word=whole_word,
                boolean=boolean,
                buckets=buckets,
                on_update=lambda j: self.sse.publish(file_id, "search", j.status_dict()),
            )
            self.searches[file_id] = {search_id: job}

        self.sse.publish(file_id, "search", job.status_dict())
        return job

    def get_search(self, file_id: str, search_id: str) -> SearchJob | None:
        with self._lock:
            return self.searches.get(file_id, {}).get(search_id)

    def cancel_search(self, file_id: str, search_id: str) -> bool:
        with self._lock:
            job = self.searches.get(file_id, {}).pop(search_id, None)
        if job is None:
            return False
        job.cancel()
        self.sse.publish(file_id, "search", job.status_dict())
        return True

    def _on_file_change(self, indexer: LogFileIndexer) -> None:
        self.sse.publish(indexer.id, "status", indexer.status_dict())
        with self._lock:
            jobs = list(self.searches.get(indexer.id, {}).values())
        for job in jobs:
            job.notify_appended()

    def clear_all_files(self) -> int:
        with self._lock:
            file_ids = list(self.files.keys())
        for fid in file_ids:
            self.close_file(fid)
        with self._lock:
            self.manual_offsets.clear()
            self.file_log_types.clear()
            self._last_analysis = None
            self._analysis_sig = ()
            self._last_report = None
            self._report_sig = ()
        return len(file_ids)

    def shutdown(self) -> None:
        self.clear_all_files()


def _browse_directory(raw_path: str | None) -> dict[str, Any]:
    if not raw_path or not str(raw_path).strip():
        target = Path.cwd()
    else:
        target = Path(raw_path).expanduser().resolve()

    if not target.exists():
        raise FileNotFoundError(f"Directory not found: {target}")
    if target.is_file():
        target = target.parent

    entries: list[dict[str, Any]] = []
    with os.scandir(target) as it:
        for entry in it:
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
                stat = entry.stat(follow_symlinks=False)
                entries.append(
                    {
                        "name": entry.name,
                        "path": str(Path(entry.path)),
                        "is_dir": is_dir,
                        "size": 0 if is_dir else stat.st_size,
                        "modified": stat.st_mtime,
                    }
                )
            except OSError:
                continue

    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    parent = str(target.parent) if target.parent != target else str(target)
    return {
        "path": str(target),
        "parent": parent,
        "entries": entries,
    }


def make_handler(state: AppState, frontend_dir: Path = FRONTEND_DIR) -> type[BaseHTTPRequestHandler]:
    """Build a request handler class bound to the provided AppState."""

    resolved_frontend = frontend_dir.resolve()

    class KloggRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep stdout clean; errors still surface via structured responses
            return

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_error_json(self, message: str, status: int = HTTPStatus.BAD_REQUEST) -> None:
            self._send_json({"error": message}, status=status)

        def _read_json_body(self) -> dict[str, Any]:
            length_hdr = self.headers.get("Content-Length")
            if not length_hdr:
                return {}
            length = int(length_hdr)
            if length > 72 * 1024 * 1024:
                raise ValueError("Request body too large.")
            raw = self.rfile.read(length) if length > 0 else b""
            if not raw:
                return {}
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object.")
            return data

        def _parse_int(self, query: dict[str, list[str]], key: str, default: int) -> int:
            vals = query.get(key)
            if not vals:
                return default
            try:
                return int(vals[0])
            except ValueError as exc:
                raise ValueError(f"Invalid integer for '{key}': {vals[0]}") from exc

        def _serve_static(self, rel_path: str) -> None:
            cleaned = unquote(rel_path).lstrip("/")
            if not cleaned:
                cleaned = "index.html"
            candidate = (resolved_frontend / cleaned).resolve()
            try:
                candidate.relative_to(resolved_frontend)
            except ValueError:
                self._send_error_json("Forbidden", HTTPStatus.FORBIDDEN)
                return

            if not candidate.exists() or not candidate.is_file():
                # Fallback to index.html for root SPA routes without dots
                if "." not in Path(cleaned).name:
                    candidate = resolved_frontend / "index.html"
                if not candidate.exists() or not candidate.is_file():
                    self._send_error_json("Not found", HTTPStatus.NOT_FOUND)
                    return

            mime, _ = mimetypes.guess_type(str(candidate))
            content_type = mime or "application/octet-stream"
            if content_type.startswith("text/") or content_type == "application/javascript":
                content_type = f"{content_type}; charset=utf-8"

            data = candidate.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _serve_sse(self, file_id: str) -> None:
            indexer = state.get_file(file_id)
            if indexer is None:
                self._send_error_json("File not found", HTTPStatus.NOT_FOUND)
                return

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            q = state.sse.subscribe(file_id)

            def write_event(event_name: str, data_obj: dict[str, Any]) -> bool:
                body = json.dumps(data_obj, ensure_ascii=False)
                chunk = f"event: {event_name}\ndata: {body}\n\n".encode("utf-8")
                try:
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    return True
                except OSError:
                    return False

            try:
                if not write_event("status", indexer.status_dict()):
                    return
                with state._lock:
                    active_jobs = list(state.searches.get(file_id, {}).values())
                for job in active_jobs:
                    if not write_event("search", job.status_dict()):
                        return

                while True:
                    if state.get_file(file_id) is None:
                        break
                    try:
                        event_name, payload = q.get(timeout=15.0)
                        if not write_event(event_name, payload):
                            break
                    except queue.Empty:
                        if not write_event("ping", {}):
                            break
            finally:
                state.sse.unsubscribe(file_id, q)

        def _serve_export(self, file_id: str, query: dict[str, list[str]]) -> None:
            indexer = state.get_file(file_id)
            if indexer is None:
                self._send_error_json("File not found", HTTPStatus.NOT_FOUND)
                return
            search_id = (query.get("search_id") or [""])[0].strip()
            job = state.get_search(file_id, search_id) if search_id else None
            if search_id and job is None:
                self._send_error_json("Search not found", HTTPStatus.NOT_FOUND)
                return

            stem = Path(indexer.name).stem
            suffix = "filtered" if job is not None else "export"
            filename = f"{stem}.{suffix}.txt".replace('"', "")

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()

            def write_chunk(raw: bytes) -> None:
                if not raw:
                    return
                self.wfile.write(f"{len(raw):X}\r\n".encode("ascii"))
                self.wfile.write(raw)
                self.wfile.write(b"\r\n")

            try:
                if job is not None:
                    for line in job.iter_export_lines():
                        write_chunk((line + "\n").encode("utf-8", errors="replace"))
                else:
                    for _, line in indexer.iter_lines_from(0):
                        write_chunk((line + "\n").encode("utf-8", errors="replace"))
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError:
                return

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)
            try:
                if path == "/api/health":
                    self._send_json({"status": "ok", "version": APP_VERSION})
                    return

                if path == "/api/files":
                    self._send_json({"files": state.list_files()})
                    return

                if path == "/api/highlighters":
                    self._send_json({"rules": state.highlighters.get_rules()})
                    return

                if path == "/api/llm/status":
                    self._send_json(state.llm.status())
                    return

                if path == "/api/forensics/analyze":
                    force = (query.get("refresh") or ["0"])[0] in ("1", "true")
                    self._send_json(state.get_analysis(force=force))
                    return

                if path == "/api/forensics/report/data":
                    use_llm = (query.get("use_llm") or ["0"])[0] in ("1", "true")
                    report_data = state.get_report_data(use_llm=use_llm)
                    self._send_json(report_data)
                    return

                if path == "/api/forensics/report":
                    fmt = (query.get("format") or ["md"])[0].lower()
                    # Never block downloads on a slow LLM call — reuse cached LLM narrative if available!
                    use_llm = (query.get("use_llm") or ["0"])[0] in ("1", "true")
                    report_data = state.get_report_data(use_llm=use_llm)
                    if fmt == "html":
                        raw = render_report_html(report_data).encode("utf-8")
                        self.send_response(HTTPStatus.OK)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.send_header("Content-Disposition", 'attachment; filename="cybermind-report.html"')
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                        return
                    md = render_report_markdown(report_data).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/markdown; charset=utf-8")
                    self.send_header("Content-Disposition", 'attachment; filename="cybermind-report.md"')
                    self.send_header("Content-Length", str(len(md)))
                    self.end_headers()
                    self.wfile.write(md)
                    return

                if path.startswith("/api/files/"):
                    parts = [p for p in path.split("/") if p]
                    # ["api", "files", file_id, ...]
                    if len(parts) < 3:
                        self._send_error_json("Invalid path", HTTPStatus.BAD_REQUEST)
                        return
                    file_id = parts[2]
                    indexer = state.get_file(file_id)
                    if indexer is None:
                        self._send_error_json("File not found", HTTPStatus.NOT_FOUND)
                        return

                    if len(parts) == 4 and parts[3] == "status":
                        self._send_json(indexer.status_dict())
                        return

                    if len(parts) == 4 and parts[3] == "lines":
                        start = max(0, self._parse_int(query, "start", 0))
                        count = max(1, min(2000, self._parse_int(query, "count", 120)))
                        lines = indexer.read_lines(start, count)
                        self._send_json(
                            {
                                "file_id": file_id,
                                "start": start,
                                "total": indexer.line_count,
                                "lines": lines,
                            }
                        )
                        return

                    if len(parts) == 4 and parts[3] == "stream":
                        self._serve_sse(file_id)
                        return

                    if len(parts) == 4 and parts[3] == "export":
                        self._serve_export(file_id, query)
                        return

                    if len(parts) == 6 and parts[3] == "search":
                        search_id = parts[4]
                        action = parts[5]
                        job = state.get_search(file_id, search_id)
                        if job is None:
                            self._send_error_json("Search not found", HTTPStatus.NOT_FOUND)
                            return
                        if action == "status":
                            self._send_json(job.status_dict())
                            return
                        if action == "lines":
                            start = max(0, self._parse_int(query, "start", 0))
                            count = max(1, min(2000, self._parse_int(query, "count", 120)))
                            status = job.status_dict()
                            self._send_json(
                                {
                                    "file_id": file_id,
                                    "search_id": search_id,
                                    "start": start,
                                    "total": status["match_count"],
                                    "lines": job.read_matches(start, count),
                                }
                            )
                            return
                        if action == "nearest":
                            line = self._parse_int(query, "line", 0)
                            direction = (query.get("direction") or ["next"])[0]
                            if direction not in ("next", "prev"):
                                raise ValueError("direction must be 'next' or 'prev'")
                            self._send_json(job.nearest_match(line, direction))
                            return

                    self._send_error_json("Unknown API endpoint", HTTPStatus.NOT_FOUND)
                    return

                if path.startswith("/api/"):
                    self._send_error_json("Unknown API endpoint", HTTPStatus.NOT_FOUND)
                    return

                self._serve_static(path)
            except ValueError as exc:
                self._send_error_json(str(exc), HTTPStatus.BAD_REQUEST)
            except FileNotFoundError as exc:
                self._send_error_json(str(exc), HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._send_error_json(f"Internal error: {exc}", HTTPStatus.INTERNAL_SERVER_ERROR)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json_body()

                if path == "/api/files/open":
                    indexer = state.open_file(str(body.get("path", "")))
                    self._send_json({"file": indexer.status_dict()})
                    return

                if path == "/api/files/upload":
                    fname = str(body.get("filename") or "").strip()
                    b64 = str(body.get("content_base64") or "")
                    log_type = str(body.get("log_type") or "").strip() or None
                    if not fname:
                        raise ValueError("filename is required.")
                    try:
                        raw = base64.b64decode(b64, validate=False)
                    except Exception as exc:
                        raise ValueError(f"Invalid base64 upload content: {exc}") from exc
                    st = state.save_uploaded_file(fname, raw, log_type=log_type)
                    self._send_json({"file": st})
                    return

                if path == "/api/files/clear":
                    closed_count = state.clear_all_files()
                    self._send_json({"cleared": closed_count})
                    return

                if path == "/api/files/log-type":
                    fid = str(body.get("file_id") or "")
                    lt = str(body.get("log_type") or "")
                    saved_lt = state.set_file_log_type(fid, lt)
                    self._send_json({"file_id": fid, "log_type": saved_lt})
                    return

                if path == "/api/files/browse":
                    self._send_json(_browse_directory(body.get("path")))
                    return

                if path == "/api/forensics/load-incident":
                    files = state.load_demo_incident()
                    analysis = state.get_analysis(force=True)
                    self._send_json({"files": files, "summary": analysis["summary"]})
                    return

                if path == "/api/llm/status":
                    self._send_json(state.llm.status())
                    return

                if path == "/api/forensics/analyze":
                    offsets = body.get("manual_offsets")
                    clean_offsets = offsets if isinstance(offsets, dict) else None
                    self._send_json(state.get_analysis(force=True, manual_offsets=clean_offsets))
                    return

                if path == "/api/llm/config":
                    state.llm.set_config(body)
                    self._send_json(state.llm.status())
                    return

                if path == "/api/chat":
                    question = str(body.get("question", ""))
                    history = body.get("history") if isinstance(body.get("history"), list) else []
                    active_file_id = str(body.get("active_file_id") or "").strip() or None
                    analysis = state.get_analysis(force=False)
                    with state._lock:
                        indexers = list(state.files.values())
                    reply = answer_question(
                        question,
                        analysis,
                        indexers,
                        llm_manager=state.llm,
                        history=history,
                        active_file_id=active_file_id,
                    )
                    self._send_json(reply)
                    return

                if path.startswith("/api/files/"):
                    parts = [p for p in path.split("/") if p]
                    if len(parts) < 4:
                        self._send_error_json("Invalid path", HTTPStatus.BAD_REQUEST)
                        return
                    file_id = parts[2]
                    indexer = state.get_file(file_id)
                    if indexer is None:
                        self._send_error_json("File not found", HTTPStatus.NOT_FOUND)
                        return

                    if parts[3] == "search" and len(parts) == 4:
                        job = state.start_search(
                            file_id,
                            query=str(body.get("query", "")),
                            regex=bool(body.get("regex", True)),
                            case_sensitive=bool(body.get("case_sensitive", False)),
                            whole_word=bool(body.get("whole_word", False)),
                            boolean=bool(body.get("boolean", True)),
                            buckets=int(body.get("buckets", 120)),
                        )
                        self._send_json({"search": job.status_dict()})
                        return

                    if parts[3] == "bookmarks" and len(parts) == 5 and parts[4] == "toggle":
                        line = int(body.get("line", 0))
                        bookmarks = indexer.toggle_bookmark(line)
                        state.sse.publish(file_id, "status", indexer.status_dict())
                        self._send_json({"bookmarks": bookmarks})
                        return

                    if parts[3] == "tail" and len(parts) == 4:
                        enabled = bool(body.get("enabled", True))
                        actual = indexer.set_tail(enabled)
                        state.sse.publish(file_id, "status", indexer.status_dict())
                        self._send_json({"tail_enabled": actual})
                        return

                self._send_error_json("Unknown API endpoint", HTTPStatus.NOT_FOUND)
            except KeyError as exc:
                self._send_error_json(str(exc), HTTPStatus.NOT_FOUND)
            except ValueError as exc:
                self._send_error_json(str(exc), HTTPStatus.BAD_REQUEST)
            except FileNotFoundError as exc:
                self._send_error_json(str(exc), HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._send_error_json(f"Internal error: {exc}", HTTPStatus.INTERNAL_SERVER_ERROR)

        def do_PUT(self) -> None:
            parsed = urlparse(self.path)
            try:
                if parsed.path == "/api/highlighters":
                    body = self._read_json_body()
                    rules = body.get("rules")
                    if not isinstance(rules, list):
                        raise ValueError("'rules' must be a list.")
                    saved = state.highlighters.set_rules(rules)
                    self._send_json({"rules": saved})
                    return
                self._send_error_json("Unknown API endpoint", HTTPStatus.NOT_FOUND)
            except ValueError as exc:
                self._send_error_json(str(exc), HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self._send_error_json(f"Internal error: {exc}", HTTPStatus.INTERNAL_SERVER_ERROR)

        def do_DELETE(self) -> None:
            parsed = urlparse(self.path)
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) == 3 and parts[0] == "api" and parts[1] == "files":
                file_id = parts[2]
                if not state.close_file(file_id):
                    self._send_error_json("File not found", HTTPStatus.NOT_FOUND)
                    return
                self._send_json({"closed": file_id})
                return

            if len(parts) == 5 and parts[0] == "api" and parts[1] == "files" and parts[3] == "search":
                file_id, search_id = parts[2], parts[4]
                cancelled = state.cancel_search(file_id, search_id)
                self._send_json({"cancelled": cancelled})
                return

            self._send_error_json("Unknown API endpoint", HTTPStatus.NOT_FOUND)

    return KloggRequestHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    initial_files: list[str] | None = None,
    config_dir: Path | None = None,
) -> tuple[ThreadingHTTPServer, AppState]:
    """Create a configured ThreadingHTTPServer and AppState without starting the loop."""
    state = AppState(config_dir=config_dir)
    for fpath in initial_files or []:
        try:
            state.open_file(fpath)
        except OSError:
            pass
    handler_cls = make_handler(state, FRONTEND_DIR)
    server = ThreadingHTTPServer((host, port), handler_cls)
    server.daemon_threads = True
    return server, state


def serve(
    host: str = "127.0.0.1",
    port: int = 8765,
    initial_files: list[str] | None = None,
) -> None:
    server, state = create_server(host=host, port=port, initial_files=initial_files)
    url = f"http://{host}:{server.server_address[1]}"
    print(f"CyberMind (CyberTrace) v{APP_VERSION} running at {url}", flush=True)
    print(f"Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down CyberMind...", flush=True)
    finally:
        state.shutdown()
        server.server_close()
