"""High-speed boolean regex search engine with histogram and incremental tail search."""
from __future__ import annotations

import array
import bisect
import concurrent.futures
import re
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from .indexer import LogFileIndexer

BATCH_SIZE = 4096
PARALLEL_THRESHOLD_LINES = 40_000


class QueryParseError(ValueError):
    """Raised when a search expression or regex pattern is invalid."""


@dataclass(frozen=True)
class _ExprNode:
    kind: str  # "TERM", "NOT", "AND", "OR"
    value: Any = None
    left: _ExprNode | None = None
    right: _ExprNode | None = None


def _compile_pattern(term: str, *, regex: bool, case_sensitive: bool, whole_word: bool) -> tuple[re.Pattern[str], str]:
    flags = 0 if case_sensitive else re.IGNORECASE
    pat = term if regex else re.escape(term)
    if whole_word:
        pat = rf"\b(?:{pat})\b"
    try:
        return re.compile(pat, flags), term
    except re.error as exc:
        raise QueryParseError(f"Invalid regex '{term}': {exc}") from exc


def _tokenize_boolean(query: str) -> list[tuple[str, str]]:
    """Tokenize boolean search query into (kind, value) tokens."""
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(query)
    while i < n:
        ch = query[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            tokens.append(("LPAREN", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(("RPAREN", ")"))
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = query[i]
                if c == "\\" and i + 1 < n and query[i + 1] in (quote, "\\"):
                    buf.append(query[i + 1])
                    i += 2
                    continue
                if c == quote:
                    closed = True
                    i += 1
                    break
                buf.append(c)
                i += 1
            if not closed:
                raise QueryParseError("Unterminated quoted string in search query.")
            tokens.append(("TERM", "".join(buf)))
            continue

        start = i
        while i < n and not query[i].isspace() and query[i] not in "()":
            i += 1
        word = query[start:i]
        upper = word.upper()
        if upper in ("AND", "OR", "NOT"):
            tokens.append((upper, upper))
        else:
            tokens.append(("TERM", word))
    return tokens


def _insert_implicit_and(tokens: list[tuple[str, str]]) -> list[tuple[str, str]]:
    if not tokens:
        return tokens
    out: list[tuple[str, str]] = [tokens[0]]
    for tok in tokens[1:]:
        prev_kind = out[-1][0]
        cur_kind = tok[0]
        if prev_kind in ("TERM", "RPAREN") and cur_kind in ("TERM", "LPAREN", "NOT"):
            out.append(("AND", "AND"))
        out.append(tok)
    return out


class _BooleanParser:
    def __init__(self, tokens: list[tuple[str, str]], *, regex: bool, case_sensitive: bool, whole_word: bool) -> None:
        self.tokens = tokens
        self.pos = 0
        self.regex = regex
        self.case_sensitive = case_sensitive
        self.whole_word = whole_word
        self.positive_terms: list[str] = []

    def _peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self) -> tuple[str, str]:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> _ExprNode:
        if not self.tokens:
            raise QueryParseError("Empty search query.")
        node = self._parse_or(negated=False)
        if self._peek() is not None:
            raise QueryParseError(f"Unexpected token '{self._peek()[1]}' in search query.")
        return node

    def _parse_or(self, *, negated: bool) -> _ExprNode:
        node = self._parse_and(negated=negated)
        while (tok := self._peek()) is not None and tok[0] == "OR":
            self._consume()
            right = self._parse_and(negated=negated)
            node = _ExprNode(kind="OR", left=node, right=right)
        return node

    def _parse_and(self, *, negated: bool) -> _ExprNode:
        node = self._parse_not(negated=negated)
        while (tok := self._peek()) is not None and tok[0] == "AND":
            self._consume()
            right = self._parse_not(negated=negated)
            node = _ExprNode(kind="AND", left=node, right=right)
        return node

    def _parse_not(self, *, negated: bool) -> _ExprNode:
        if (tok := self._peek()) is not None and tok[0] == "NOT":
            self._consume()
            child = self._parse_not(negated=not negated)
            return _ExprNode(kind="NOT", left=child)
        return self._parse_primary(negated=negated)

    def _parse_primary(self, *, negated: bool) -> _ExprNode:
        tok = self._peek()
        if tok is None:
            raise QueryParseError("Unexpected end of search query.")
        if tok[0] == "LPAREN":
            self._consume()
            node = self._parse_or(negated=negated)
            nxt = self._peek()
            if nxt is None or nxt[0] != "RPAREN":
                raise QueryParseError("Missing closing parenthesis ')' in search query.")
            self._consume()
            return node
        if tok[0] == "TERM":
            self._consume()
            compiled, raw = _compile_pattern(
                tok[1],
                regex=self.regex,
                case_sensitive=self.case_sensitive,
                whole_word=self.whole_word,
            )
            if not negated and raw not in self.positive_terms:
                self.positive_terms.append(raw)
            return _ExprNode(kind="TERM", value=compiled)
        raise QueryParseError(f"Unexpected operator '{tok[1]}' in search query.")


def _eval_node(node: _ExprNode, line: str) -> bool:
    if node.kind == "TERM":
        return node.value.search(line) is not None
    if node.kind == "NOT":
        return not _eval_node(node.left, line)  # type: ignore[arg-type]
    if node.kind == "AND":
        return _eval_node(node.left, line) and _eval_node(node.right, line)  # type: ignore[arg-type]
    if node.kind == "OR":
        return _eval_node(node.left, line) or _eval_node(node.right, line)  # type: ignore[arg-type]
    return False


def _build_matcher(
    query: str,
    *,
    regex: bool,
    case_sensitive: bool,
    whole_word: bool,
    boolean: bool,
) -> tuple[Callable[[str], bool], list[str]]:
    if not query or not query.strip():
        raise QueryParseError("Empty search query.")

    if not boolean:
        pat, raw = _compile_pattern(query, regex=regex, case_sensitive=case_sensitive, whole_word=whole_word)
        return (lambda line: pat.search(line) is not None), [raw]

    tokens = _insert_implicit_and(_tokenize_boolean(query))
    parser = _BooleanParser(tokens, regex=regex, case_sensitive=case_sensitive, whole_word=whole_word)
    tree = parser.parse()
    # Fast path for single positive term
    if tree.kind == "TERM":
        pat = tree.value
        return (lambda line: pat.search(line) is not None), parser.positive_terms
    return (lambda line: _eval_node(tree, line)), parser.positive_terms


def _match_batch(args: tuple[list[tuple[int, str]], Callable[[str], bool]]) -> list[int]:
    batch, matcher = args
    return [line_no for line_no, text in batch if matcher(text)]


class SearchJob:
    """Background search job with compact match storage, histogram, and incremental tail updates."""

    def __init__(
        self,
        search_id: str,
        indexer: LogFileIndexer,
        query: str,
        *,
        regex: bool = True,
        case_sensitive: bool = False,
        whole_word: bool = False,
        boolean: bool = True,
        buckets: int = 120,
        on_update: Callable[[SearchJob], None] | None = None,
    ) -> None:
        self.id = search_id
        self.indexer = indexer
        self.query = query
        self.regex = regex
        self.case_sensitive = case_sensitive
        self.whole_word = whole_word
        self.boolean = boolean
        self.buckets = max(8, min(480, int(buckets)))
        self._on_update = on_update

        self._lock = threading.RLock()
        self._cancel_event = threading.Event()
        self._wakeup_event = threading.Event()
        self._done_event = threading.Event()

        self._matches: array.array[int] = array.array("Q")
        self._histogram: list[int] = [0] * self.buckets
        self._scanned_lines = 0
        self._total_lines = indexer.line_count
        self._tracked_revision = indexer.revision
        self._running = False
        self._elapsed_ms = 0.0
        self._error: str | None = None
        self._highlight_terms: list[str] = []
        self._matcher: Callable[[str], bool] | None = None
        self._thread: threading.Thread | None = None

        try:
            matcher, terms = _build_matcher(
                query,
                regex=regex,
                case_sensitive=case_sensitive,
                whole_word=whole_word,
                boolean=boolean,
            )
            self._matcher = matcher
            self._highlight_terms = terms
        except QueryParseError as exc:
            self._error = str(exc)
            self._done_event.set()
            return

        self.start()

    def start(self) -> None:
        if self._error is not None:
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._run,
            name=f"klogg-search-{self.id}",
            daemon=True,
        )
        self._thread.start()

    def cancel(self) -> None:
        self._cancel_event.set()
        self._wakeup_event.set()
        with self._lock:
            self._running = False

    def notify_appended(self) -> None:
        """Trigger incremental scan of newly appended lines (or restart on rotation)."""
        if self._cancel_event.is_set() or self._error is not None:
            return
        with self._lock:
            rev = self.indexer.revision
            cur_total = self.indexer.line_count
            if rev == self._tracked_revision and cur_total <= self._scanned_lines:
                return
            self._done_event.clear()
            self._running = True
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(
                target=self._run,
                name=f"klogg-search-{self.id}",
                daemon=True,
            )
            self._thread.start()
        else:
            self._wakeup_event.set()

    def wait(self, timeout: float = 30.0) -> bool:
        return self._done_event.wait(timeout=timeout)

    def _emit_update(self) -> None:
        if self._on_update is not None:
            try:
                self._on_update(self)
            except Exception:
                pass

    def _rebuild_histogram_locked(self, total_lines: int) -> None:
        hist = [0] * self.buckets
        if total_lines > 0 and self._matches:
            scale = self.buckets / total_lines
            max_idx = self.buckets - 1
            for ln in self._matches:
                b = int(ln * scale)
                if b > max_idx:
                    b = max_idx
                hist[b] += 1
        self._histogram = hist

    def _run(self) -> None:
        assert self._matcher is not None
        matcher = self._matcher
        t0 = time.perf_counter()

        try:
            while not self._cancel_event.is_set():
                cur_rev = self.indexer.revision
                total_lines = self.indexer.line_count
                with self._lock:
                    if cur_rev != self._tracked_revision:
                        self._matches = array.array("Q")
                        self._histogram = [0] * self.buckets
                        self._scanned_lines = 0
                        self._tracked_revision = cur_rev
                    start_line = self._scanned_lines
                    self._total_lines = total_lines
                    self._running = True

                if start_line >= total_lines:
                    break

                use_parallel = (total_lines - start_line) >= PARALLEL_THRESHOLD_LINES
                last_emit = time.monotonic()

                if use_parallel:
                    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                        pending: list[concurrent.futures.Future[list[int]]] = []
                        batch: list[tuple[int, str]] = []
                        scanned = start_line

                        for line_no, text in self.indexer.iter_lines_from(start_line):
                            if self._cancel_event.is_set():
                                break
                            batch.append((line_no, text))
                            scanned = line_no + 1
                            if len(batch) >= BATCH_SIZE:
                                pending.append(pool.submit(_match_batch, (batch, matcher)))
                                batch = []
                                if len(pending) >= 8:
                                    hits = pending.pop(0).result()
                                    with self._lock:
                                        if hits:
                                            self._matches.extend(hits)
                                        self._scanned_lines = scanned
                                        self._elapsed_ms = (time.perf_counter() - t0) * 1000.0
                                        self._rebuild_histogram_locked(max(total_lines, scanned))
                                    if time.monotonic() - last_emit >= 0.15:
                                        self._emit_update()
                                        last_emit = time.monotonic()

                        if batch and not self._cancel_event.is_set():
                            pending.append(pool.submit(_match_batch, (batch, matcher)))

                        for fut in pending:
                            if self._cancel_event.is_set():
                                break
                            hits = fut.result()
                            with self._lock:
                                if hits:
                                    self._matches.extend(hits)

                        with self._lock:
                            self._scanned_lines = scanned
                            self._total_lines = max(total_lines, scanned)
                            self._elapsed_ms = (time.perf_counter() - t0) * 1000.0
                            self._rebuild_histogram_locked(self._total_lines)
                else:
                    hits_buf: list[int] = []
                    scanned = start_line
                    for line_no, text in self.indexer.iter_lines_from(start_line):
                        if self._cancel_event.is_set():
                            break
                        if matcher(text):
                            hits_buf.append(line_no)
                        scanned = line_no + 1
                        if len(hits_buf) >= 1024 or (scanned % 8192 == 0):
                            with self._lock:
                                if hits_buf:
                                    self._matches.extend(hits_buf)
                                    hits_buf.clear()
                                self._scanned_lines = scanned
                                self._total_lines = max(total_lines, scanned)
                                self._elapsed_ms = (time.perf_counter() - t0) * 1000.0
                                self._rebuild_histogram_locked(self._total_lines)
                            if time.monotonic() - last_emit >= 0.15:
                                self._emit_update()
                                last_emit = time.monotonic()

                    with self._lock:
                        if hits_buf:
                            self._matches.extend(hits_buf)
                        self._scanned_lines = scanned
                        self._total_lines = max(total_lines, scanned)
                        self._elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        self._rebuild_histogram_locked(self._total_lines)

                # Check if more lines were appended while scanning
                if self.indexer.line_count <= self._scanned_lines and self.indexer.revision == cur_rev:
                    break
        finally:
            with self._lock:
                self._running = False
                self._elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._done_event.set()
            self._emit_update()

    def status_dict(self) -> dict[str, Any]:
        with self._lock:
            total = self._total_lines
            scanned = self._scanned_lines
            progress = 1.0 if (not self._running and self._error is not None) else (
                min(1.0, scanned / total) if total > 0 else 1.0
            )
            return {
                "id": self.id,
                "file_id": self.indexer.id,
                "query": self.query,
                "regex": self.regex,
                "case_sensitive": self.case_sensitive,
                "whole_word": self.whole_word,
                "boolean": self.boolean,
                "running": self._running,
                "progress": round(progress, 4),
                "match_count": len(self._matches),
                "scanned_lines": scanned,
                "total_lines": total,
                "elapsed_ms": round(self._elapsed_ms, 2),
                "error": self._error,
                "histogram": list(self._histogram),
                "highlight_terms": list(self._highlight_terms),
            }

    def read_matches(self, start: int, count: int) -> list[dict[str, Any]]:
        if count <= 0:
            return []
        with self._lock:
            total = len(self._matches)
            if start >= total or total == 0:
                return []
            start = max(0, start)
            end = min(total, start + count)
            line_nos = list(self._matches[start:end])

        # Group contiguous or nearby lines minimally by reading exact lines from indexer
        out: list[dict[str, Any]] = []
        for offset, ln in enumerate(line_nos):
            rows = self.indexer.read_lines(ln, 1)
            text = rows[0]["text"] if rows else ""
            out.append({"match_index": start + offset, "no": ln, "text": text})
        return out

    def nearest_match(self, line: int, direction: str = "next") -> dict[str, Any]:
        with self._lock:
            if not self._matches:
                return {"found": False, "match_index": None, "no": None}
            if direction == "next":
                idx = bisect.bisect_left(self._matches, line)
                if idx < len(self._matches):
                    return {"found": True, "match_index": idx, "no": int(self._matches[idx])}
                return {"found": False, "match_index": None, "no": None}
            idx = bisect.bisect_right(self._matches, line) - 1
            if idx >= 0:
                return {"found": True, "match_index": idx, "no": int(self._matches[idx])}
            return {"found": False, "match_index": None, "no": None}

    def iter_export_lines(self) -> Iterator[str]:
        with self._lock:
            line_nos = list(self._matches)
        for ln in line_nos:
            rows = self.indexer.read_lines(ln, 1)
            if rows:
                yield rows[0]["text"]
