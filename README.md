# CyberMind (CyberTrace × klogg)

A fresh, fast, klogg-inspired graphical log explorer built with **Python 3.11 (stdlib only)** and a **zero-build ES Modules Web UI** inspired by [`variar/klogg`](https://github.com/variar/klogg).

## Features
- **Direct Disk Streaming (Zero RAM Bloat):** Append-only checkpointed byte-offset line index streams multi-gigabyte logs directly from disk.
- **Rotation & Truncation Detection:** SHA-256 prefix fingerprint + size monitoring automatically resets and re-indexes rotated/truncated files.
- **Boolean Regex Search Engine:** Combine regex or literal patterns with `AND`, `OR`, `NOT`, parentheses `(...)`, and quoted phrases.
- **Split View:** Virtualized 60fps Main View + synchronized Filtered Matches pane with a draggable divider.
- **Match Overview Bar:** Canvas density minimap across the whole file — click or drag to jump instantly.
- **Live Tail Mode:** Real-time Server-Sent Events (SSE) push new lines and update active searches incrementally.
- **Encoding Autodetection:** BOM detection (`utf-8-sig`, `utf-16-*`, `utf-32-*`), UTF-8 validation, and `cp1252` fallback.
- **Syntax Highlighters:** Customizable regex rule presets persisted to `config/highlighters.json`.
- **Keyboard Shortcuts:** `vi`/`less`-inspired navigation (`/`, `n`/`N`, `j`/`k`, `gg`/`G`, `m`, `b`, `f`, `w`, `Ctrl+G`, `Ctrl+O`, `?`).

## Quick Start
```powershell
# Launch with an auto-generated 50,000-line demo log:
C:\Users\kaush\AppData\Local\Programs\Python\Python311\python.exe run.py --demo

# Or open one or more specific log files:
C:\Users\kaush\AppData\Local\Programs\Python\Python311\python.exe run.py path\to\app.log

# Generate a custom sample log and simulate live tailing:
C:\Users\kaush\AppData\Local\Programs\Python\Python311\python.exe -m backend.sample_gen samples\live.log --tail
```

## Running Tests
```powershell
# Backend unittest suite
C:\Users\kaush\AppData\Local\Programs\Python\Python311\python.exe -m unittest discover -s tests -v

# Frontend ES module tests
node --test tests\test_frontend.mjs
```
