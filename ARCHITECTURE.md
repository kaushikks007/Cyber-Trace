# CyberMind (CyberTrace) Architecture & API Contract

A fresh, fast, klogg-inspired graphical log explorer built with **Python 3.11 (stdlib only)** + **modern vanilla ES Modules Web UI** (no heavy installs, runs instantly).

## Core Design Principles (from `variar/klogg`)
1. **Direct Disk Streaming (Zero RAM Bloat):** Never load entire log files into memory. Build an append-only byte-offset checkpoint index and stream lines directly from disk on demand.
2. **Append-Only Index with Rotation/Truncation Detection:** Periodically validate file size and prefix fingerprint (SHA-256 of first 4 KB). Appended bytes are indexed incrementally; truncation or header change triggers automatic re-index.
3. **Boolean Regex Search Engine:** Support literal, PCRE-like Python `re`, case-sensitivity, whole-word, and boolean expressions (`AND`, `OR`, `NOT`, parentheses `(...)`, quoted phrases).
4. **Match Overview Bar:** Histogram of match counts bucketed across the entire file's line count so users can see match density at a glance and click to jump.
5. **Split View:** Main View (full file, virtualized 60fps scrolling) + Filtered View (search matches only, synchronized line jump).
6. **Live File Monitoring (Tail Mode):** Detect appended bytes in near real time and push updates via Server-Sent Events (SSE). Incremental search evaluates newly appended lines automatically.
7. **Encoding Autodetection:** Detect BOM (`utf-8-sig`, `utf-16-le`, `utf-16-be`, `utf-32-*`), validate UTF-8 chunks, and fall back to `cp1252` / `latin-1`.
8. **Custom Highlighters & Keyboard Navigation:** Configurable regex highlighter rules + vi/less-inspired keyboard bindings.

## Directory Structure
```
C:\cybermind\cybermind\
├── ARCHITECTURE.md
├── run.py                    # Single-command launcher (python run.py [optional_file])
├── backend/
│   ├── __init__.py
│   ├── indexer.py            # Append-only line indexer, encoding detector, live tail watcher
│   ├── search.py             # Boolean regex parser, parallel scanner, histogram, incremental tail search
│   ├── highlighters.py       # Built-in presets + persistent custom regex highlight rules
│   ├── server.py             # ThreadingHTTPServer + SSE event bus + static frontend server
│   └── sample_gen.py         # Realistic multi-format log generator + live tail simulator
├── frontend/
│   ├── index.html            # Main IDE-style shell
│   ├── styles.css            # Dark theme, split pane, virtual scroll, crisp typography
│   ├── api.js                # REST + SSE client wrapper
│   ├── highlight.js          # Client-side regex highlighter + match span renderer
│   └── app.js                # Virtual scroller, split view, overview canvas, tabs, shortcuts, modals
├── tests/
│   ├── test_backend.py       # unittest suite for indexer, search, highlighters, server API
│   └── test_frontend.mjs     # node --test suite verifying frontend modules & syntax
└── samples/                  # Generated sample log files
```

## REST + SSE API Contract (`http://127.0.0.1:8765`)

All JSON responses use UTF-8 and return appropriate HTTP status codes. Errors return `{"error": "<message>"}`.

### Health
- `GET /api/health` -> `{"status": "ok", "version": "1.0.0"}`

### Files & Tabs
- `POST /api/files/open` body: `{"path": "<absolute_or_relative_path>"}`
  -> `{"file": <FileStatus>}`
- `GET /api/files`
  -> `{"files": [<FileStatus>, ...]}`
- `DELETE /api/files/<file_id>`
  -> `{"closed": "<file_id>"}`
- `GET /api/files/<file_id>/status`
  -> `<FileStatus>`:
  ```json
  {
    "id": "abc123",
    "path": "C:\\...\\app.log",
    "name": "app.log",
    "size": 1048576,
    "line_count": 12000,
    "encoding": "utf-8",
    "indexing": false,
    "progress": 1.0,
    "revision": 3,
    "tail_enabled": true,
    "modified": 1735464000.12,
    "bookmarks": [10, 42]
  }
  ```
- `GET /api/files/<file_id>/lines?start=0&count=120`
  ->
  ```json
  {
    "file_id": "abc123",
    "start": 0,
    "total": 12000,
    "lines": [
      {"no": 0, "text": "2026-12-29T10:00:00Z INFO Server started"}
    ]
  }
  ```
  (Note: `no` is 0-indexed line number; UI displays `no + 1`.)

### Search (Boolean Regex + Match Overview Histogram)
- `POST /api/files/<file_id>/search`
  body:
  ```json
  {
    "query": "ERROR AND NOT healthcheck",
    "regex": true,
    "case_sensitive": false,
    "whole_word": false,
    "boolean": true,
    "buckets": 120
  }
  ```
  -> `{"search": <SearchStatus>}`
- `GET /api/files/<file_id>/search/<search_id>/status`
  -> `<SearchStatus>`:
  ```json
  {
    "id": "s1",
    "file_id": "abc123",
    "query": "ERROR AND NOT healthcheck",
    "regex": true,
    "case_sensitive": false,
    "whole_word": false,
    "boolean": true,
    "running": false,
    "progress": 1.0,
    "match_count": 318,
    "scanned_lines": 12000,
    "total_lines": 12000,
    "elapsed_ms": 42.5,
    "error": null,
    "histogram": [0, 2, 5, 0, ...],
    "highlight_terms": ["ERROR"]
  }
  ```
- `GET /api/files/<file_id>/search/<search_id>/lines?start=0&count=120`
  ->
  ```json
  {
    "file_id": "abc123",
    "search_id": "s1",
    "start": 0,
    "total": 318,
    "lines": [
      {"match_index": 0, "no": 45, "text": "... ERROR ..."}
    ]
  }
  ```
- `GET /api/files/<file_id>/search/<search_id>/nearest?line=500&direction=next`
  -> `{"found": true, "match_index": 12, "no": 512}` (direction: `next` | `prev`)
- `DELETE /api/files/<file_id>/search/<search_id>`
  -> `{"cancelled": true}`

### Bookmarks & Tail
- `POST /api/files/<file_id>/bookmarks/toggle` body: `{"line": 42}`
  -> `{"bookmarks": [10, 42]}`
- `POST /api/files/<file_id>/tail` body: `{"enabled": true}`
  -> `{"tail_enabled": true}`

### Highlighters
- `GET /api/highlighters`
  -> `{"rules": [<HighlighterRule>, ...]}`
- `PUT /api/highlighters`
  body: `{"rules": [<HighlighterRule>, ...]}`
  -> `{"rules": [<HighlighterRule>, ...]}`
  HighlighterRule:
  ```json
  {
    "id": "rule-err",
    "name": "Error Severity",
    "pattern": "\\b(ERROR|FATAL|CRITICAL|EXCEPTION|TRACEBACK)\\b",
    "case_sensitive": false,
    "enabled": true,
    "color": "#ff6b6b",
    "background": "rgba(255,107,107,0.14)",
    "bold": true,
    "whole_line": false
  }
  ```

### Export & File Browser
- `GET /api/files/<file_id>/export?search_id=<sid>&format=txt` (streams matching lines as downloadable text file)
- `POST /api/files/browse` body: `{"path": "C:\\cybermind"}`
  -> `{"path": "C:\\cybermind", "parent": "C:\\", "entries": [{"name": "app.log", "path": "...", "is_dir": false, "size": 1234, "modified": 1735464000}]}`

### Server-Sent Events (Live Updates)
- `GET /api/files/<file_id>/stream`
  Emits SSE events:
  - `event: status` data: `<FileStatus>`
  - `event: search` data: `<SearchStatus>`
  - `event: ping` data: `{}` (keepalive every 15s)
