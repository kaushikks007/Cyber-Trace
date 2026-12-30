"""Append-only checkpointed byte-offset line indexer with encoding detection and live tail."""
from __future__ import annotations

import array
import codecs
import hashlib
import os
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

CHECKPOINT_INTERVAL = 32
SCAN_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB binary chunks
FINGERPRINT_BYTES = 4096
POLL_INTERVAL = 0.25

_BOMS: tuple[tuple[bytes, str, int], ...] = (
    (codecs.BOM_UTF32_LE, "utf-32-le", 4),
    (codecs.BOM_UTF32_BE, "utf-32-be", 4),
    (codecs.BOM_UTF8, "utf-8-sig", 3),
    (codecs.BOM_UTF16_LE, "utf-16-le", 2),
    (codecs.BOM_UTF16_BE, "utf-16-be", 2),
)


def _newline_pattern(encoding: str) -> tuple[bytes, int]:
    """Return (encoded LF byte sequence, unit width in bytes)."""
    enc = encoding.lower()
    if enc == "utf-16-le":
        return b"\n\x00", 2
    if enc == "utf-16-be":
        return b"\x00\n", 2
    if enc == "utf-32-le":
        return b"\n\x00\x00\x00", 4
    if enc == "utf-32-be":
        return b"\x00\x00\x00\n", 4
    return b"\n", 1


def detect_encoding(path: Path) -> tuple[str, int]:
    """Detect text encoding and BOM byte length without reading the entire file."""
    try:
        with path.open("rb") as fh:
            sample = fh.read(65536)
    except OSError:
        return "utf-8", 0

    for bom, enc, bom_len in _BOMS:
        if sample.startswith(bom):
            return enc, bom_len

    if not sample:
        return "utf-8", 0

    # Heuristic check for UTF-16 without BOM using null-byte alignment
    if len(sample) >= 4:
        even_nulls = sample[0::2].count(0)
        odd_nulls = sample[1::2].count(0)
        half = len(sample) // 2
        if odd_nulls > half * 0.6 and even_nulls < half * 0.1:
            return "utf-16-le", 0
        if even_nulls > half * 0.6 and odd_nulls < half * 0.1:
            return "utf-16-be", 0

    try:
        sample.decode("utf-8")
        return "utf-8", 0
    except UnicodeDecodeError as exc:
        # Handle a multi-byte UTF-8 sequence split right at the 64 KB sample boundary
        if exc.start >= len(sample) - 4:
            try:
                sample[: exc.start].decode("utf-8")
                return "utf-8", 0
            except UnicodeDecodeError:
                pass
        return "cp1252", 0


def _read_fingerprint(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            data = fh.read(FINGERPRINT_BYTES)
        return hashlib.sha256(data).hexdigest()
    except OSError:
        return ""


class LogFileIndexer:
    """Thread-safe append-only line indexer inspired by variar/klogg.

    Stores exact byte offsets only every CHECKPOINT_INTERVAL lines in a compact
    unsigned 64-bit array('Q'), keeping RAM usage minimal even on multi-GB logs.
    """

    def __init__(
        self,
        path: str | Path,
        file_id: str,
        on_change: Callable[[LogFileIndexer], None] | None = None,
    ) -> None:
        self.id = file_id
        self._path = Path(path).resolve()
        self.path = str(self._path)
        self.name = self._path.name
        self._on_change = on_change

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._thread: threading.Thread | None = None

        self.encoding = "utf-8"
        self._bom_len = 0
        self._nl_bytes = b"\n"
        self._unit = 1

        self.size = 0
        self.modified = 0.0
        self.indexing = False
        self.progress = 0.0
        self.revision = 0
        self.tail_enabled = True
        self._bookmarks: set[int] = set()

        # Byte offset of line `i * CHECKPOINT_INTERVAL`
        self._checkpoints: array.array[int] = array.array("Q")
        self._indexed_offset = 0
        self._completed_lines = 0  # lines ending with \n
        self._has_trailing_partial = False
        self._fingerprint = ""
        self._last_mtime = 0.0

    @property
    def line_count(self) -> int:
        with self._lock:
            return self._completed_lines + (1 if self._has_trailing_partial else 0)

    @property
    def bookmarks(self) -> list[int]:
        with self._lock:
            return sorted(self._bookmarks)

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name=f"klogg-indexer-{self.id}",
            daemon=True,
        )
        self._thread.start()

    def wait_ready(self, timeout: float = 30.0) -> bool:
        return self._ready_event.wait(timeout=timeout)

    def close(self) -> None:
        self._stop_event.set()
        t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=2.0)

    def toggle_bookmark(self, line: int) -> list[int]:
        with self._lock:
            if line < 0:
                return sorted(self._bookmarks)
            if line in self._bookmarks:
                self._bookmarks.remove(line)
            else:
                self._bookmarks.add(line)
            return sorted(self._bookmarks)

    def set_tail(self, enabled: bool) -> bool:
        with self._lock:
            self.tail_enabled = bool(enabled)
            return self.tail_enabled

    def status_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "id": self.id,
                "path": self.path,
                "name": self.name,
                "size": self.size,
                "line_count": self._completed_lines + (1 if self._has_trailing_partial else 0),
                "encoding": self.encoding,
                "indexing": self.indexing,
                "progress": round(self.progress, 4),
                "revision": self.revision,
                "tail_enabled": self.tail_enabled,
                "modified": self.modified,
                "bookmarks": sorted(self._bookmarks),
            }

    def _emit_change(self) -> None:
        if self._on_change is not None:
            try:
                self._on_change(self)
            except Exception:
                pass

    def _reset_index_locked(self, file_size: int, mtime: float) -> None:
        enc, bom_len = detect_encoding(self._path)
        self.encoding = enc
        self._bom_len = bom_len
        self._nl_bytes, self._unit = _newline_pattern(enc)
        self._checkpoints = array.array("Q")
        self._checkpoints.append(bom_len)
        self._indexed_offset = bom_len
        self._completed_lines = 0
        self._has_trailing_partial = False
        self.size = file_size
        self.modified = mtime
        self._last_mtime = mtime
        self._fingerprint = _read_fingerprint(self._path)
        self.revision += 1
        self.progress = 1.0 if file_size <= bom_len else 0.0

    def _run_loop(self) -> None:
        try:
            self._index_pass(initial=True)
        finally:
            self._ready_event.set()

        while not self._stop_event.wait(POLL_INTERVAL):
            with self._lock:
                tail = self.tail_enabled
            if not tail:
                continue
            try:
                self._index_pass(initial=False)
            except OSError:
                continue

    def _index_pass(self, *, initial: bool) -> None:
        try:
            stat = os.stat(self._path)
        except OSError:
            return

        file_size = stat.st_size
        mtime = stat.st_mtime
        need_reset = False

        with self._lock:
            if initial or not self._checkpoints:
                need_reset = True
            elif file_size < self._indexed_offset:
                # Truncated or rotated file
                need_reset = True
            elif file_size == self.size and mtime == self._last_mtime:
                return
            elif self._fingerprint:
                cur_fp = _read_fingerprint(self._path)
                if cur_fp and cur_fp != self._fingerprint:
                    # Header bytes changed (e.g. copytruncate / replaced with new log)
                    need_reset = True

            if need_reset:
                self._reset_index_locked(file_size, mtime)
                self.indexing = file_size > self._bom_len
            else:
                self.size = file_size
                self.modified = mtime
                self._last_mtime = mtime
                if file_size == self._indexed_offset:
                    return
                self.indexing = True

            scan_start = self._indexed_offset
            nl = self._nl_bytes
            unit = self._unit

        changed = need_reset
        last_notify = time.monotonic()

        try:
            with self._path.open("rb") as fh:
                fh.seek(scan_start)
                pos = scan_start
                while pos < file_size and not self._stop_event.is_set():
                    chunk = fh.read(SCAN_CHUNK_SIZE)
                    if not chunk:
                        break
                    # For UTF-16/UTF-32 keep reads aligned to code unit boundary
                    if unit > 1:
                        rem = len(chunk) % unit
                        if rem:
                            extra = fh.read(unit - rem)
                            if extra:
                                chunk += extra

                    chunk_len = len(chunk)
                    search_from = 0
                    new_checkpoints: list[int] = []

                    with self._lock:
                        lines_so_far = self._completed_lines

                    while True:
                        idx = chunk.find(nl, search_from)
                        if idx == -1:
                            break
                        # Ensure newline is aligned to code-unit boundary for UTF-16/32
                        if unit > 1 and (idx % unit) != 0:
                            search_from = idx + 1
                            continue
                        next_line_offset = pos + idx + unit
                        lines_so_far += 1
                        if (lines_so_far % CHECKPOINT_INTERVAL) == 0:
                            new_checkpoints.append(next_line_offset)
                        search_from = idx + unit

                    pos += chunk_len
                    with self._lock:
                        self._completed_lines = lines_so_far
                        if new_checkpoints:
                            self._checkpoints.extend(new_checkpoints)
                        self._indexed_offset = pos
                        self._has_trailing_partial = pos > self._bom_len and (
                            not chunk.endswith(nl)
                        )
                        if file_size > self._bom_len:
                            self.progress = min(1.0, (pos - self._bom_len) / max(1, file_size - self._bom_len))
                        else:
                            self.progress = 1.0
                        # Refresh fingerprint once the first 4 KB have been written
                        if len(self._fingerprint) == 0 or (scan_start < FINGERPRINT_BYTES and pos >= min(file_size, FINGERPRINT_BYTES)):
                            self._fingerprint = _read_fingerprint(self._path)
                    changed = True

                    now = time.monotonic()
                    if now - last_notify >= 0.15:
                        self._emit_change()
                        last_notify = now
        finally:
            with self._lock:
                self.indexing = False
                if self._indexed_offset >= file_size:
                    self.progress = 1.0
            if changed:
                self._emit_change()

    def _decode_line_bytes(self, raw: bytes) -> str:
        enc = "utf-8" if self.encoding == "utf-8-sig" else self.encoding
        text = raw.decode(enc, errors="replace")
        if text.endswith("\n"):
            text = text[:-1]
        if text.endswith("\r"):
            text = text[:-1]
        return text

    def _find_line_offset(self, fh: Any, target_line: int) -> int:
        with self._lock:
            cp_idx = target_line // CHECKPOINT_INTERVAL
            if cp_idx >= len(self._checkpoints):
                cp_idx = len(self._checkpoints) - 1
            base_line = cp_idx * CHECKPOINT_INTERVAL
            offset = self._checkpoints[cp_idx]
            nl = self._nl_bytes
            unit = self._unit

        fh.seek(offset)
        if base_line == target_line:
            return offset

        to_skip = target_line - base_line
        buf_pos = offset
        while to_skip > 0:
            chunk = fh.read(65536)
            if not chunk:
                return buf_pos
            if unit > 1:
                rem = len(chunk) % unit
                if rem:
                    chunk += fh.read(unit - rem)
            search_from = 0
            while to_skip > 0:
                idx = chunk.find(nl, search_from)
                if idx == -1:
                    break
                if unit > 1 and (idx % unit) != 0:
                    search_from = idx + 1
                    continue
                to_skip -= 1
                search_from = idx + unit
                if to_skip == 0:
                    return buf_pos + search_from
            buf_pos += len(chunk)
        return buf_pos

    def _read_lines_from_offset(self, fh: Any, offset: int, count: int) -> list[bytes]:
        nl = self._nl_bytes
        unit = self._unit
        fh.seek(offset)
        results: list[bytes] = []
        buf = b""
        while len(results) < count:
            chunk = fh.read(65536)
            if not chunk:
                if buf:
                    results.append(buf)
                break
            buf += chunk
            search_from = 0
            while len(results) < count:
                idx = buf.find(nl, search_from)
                if idx == -1:
                    break
                if unit > 1 and (idx % unit) != 0:
                    search_from = idx + 1
                    continue
                results.append(buf[:idx])
                buf = buf[idx + unit :]
                search_from = 0
        return results

    def read_lines(self, start: int, count: int) -> list[dict[str, Any]]:
        if count <= 0:
            return []
        with self._lock:
            total = self._completed_lines + (1 if self._has_trailing_partial else 0)
            if start >= total or total == 0:
                return []
            start = max(0, start)
            count = min(count, total - start)
            has_cp = bool(self._checkpoints)
        if not has_cp:
            return []

        try:
            with self._path.open("rb") as fh:
                offset = self._find_line_offset(fh, start)
                raw_lines = self._read_lines_from_offset(fh, offset, count)
        except OSError:
            return []

        return [
            {"no": start + i, "text": self._decode_line_bytes(raw)}
            for i, raw in enumerate(raw_lines)
        ]

    def get_line_offset_range(self, start_line: int, end_line: int) -> tuple[int, int]:
        with self._lock:
            if not self._checkpoints:
                return 0, 0
        try:
            with self._path.open("rb") as fh:
                start_off = self._find_line_offset(fh, max(0, start_line))
                end_off = self._find_line_offset(fh, max(0, end_line))
                return start_off, end_off
        except OSError:
            return 0, 0

    def iter_lines_from(self, start_line: int = 0) -> Iterator[tuple[int, str]]:
        """Stream decoded (line_no, text) tuples from disk starting at start_line."""
        with self._lock:
            total = self._completed_lines + (1 if self._has_trailing_partial else 0)
            if start_line >= total or not self._checkpoints:
                return
            nl = self._nl_bytes
            unit = self._unit
            enc = "utf-8" if self.encoding == "utf-8-sig" else self.encoding

        line_no = max(0, start_line)
        try:
            with self._path.open("rb") as fh:
                offset = self._find_line_offset(fh, line_no)
                fh.seek(offset)
                buf = b""
                while line_no < total:
                    chunk = fh.read(262144)
                    if not chunk:
                        if buf:
                            text = buf.decode(enc, errors="replace").rstrip("\r\n")
                            yield line_no, text
                        break
                    if unit > 1:
                        rem = len(chunk) % unit
                        if rem:
                            chunk += fh.read(unit - rem)
                    buf += chunk
                    search_from = 0
                    while line_no < total:
                        idx = buf.find(nl, search_from)
                        if idx == -1:
                            if search_from:
                                buf = buf[search_from:]
                            break
                        if unit > 1 and (idx % unit) != 0:
                            search_from = idx + 1
                            continue
                        raw = buf[search_from:idx]
                        text = raw.decode(enc, errors="replace")
                        if text.endswith("\r"):
                            text = text[:-1]
                        yield line_no, text
                        line_no += 1
                        search_from = idx + unit
                    else:
                        buf = b""
        except OSError:
            return
