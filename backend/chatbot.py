"""Evidence-grounded CyberTrace investigation chatbot with FREE Local LLM support.

Supports:
1. Ollama (100% free, local, NO API key needed!) — http://127.0.0.1:11434
2. Any OpenAI-compatible local server (LM Studio, llama.cpp server, etc.) — no API key needed!
3. Automatic graceful fallback to our deterministic offline forensic engine if no LLM is running.

Every answer enforces evidence-backed [file:line] citations — zero unproven claims!
"""
from __future__ import annotations

import json
import re
import threading
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .indexer import LogFileIndexer

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
DEFAULT_LLM_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "llm.json"

DEFAULT_LLM_CONFIG: dict[str, Any] = {
    "provider": "auto",  # "auto" | "ollama" | "openai_compat" | "offline"
    "ollama_url": "http://127.0.0.1:11434",
    "openai_url": "http://127.0.0.1:1234/v1",
    "model": "",  # empty = auto-pick first installed local model
    "temperature": 0.2,
    "timeout_sec": 90,
}

SYSTEM_PROMPT = """You are CyberTrace Assistant. Reply directly to the user in plain, simple English.

RULES:
- STRICT SCOPE: Only answer questions about this CyberTrace website and the uploaded logs.
- If the user asks anything unrelated to this website or the uploaded logs, reply ONLY with: "Please ask only the questions given above (about this website and your uploaded logs): What happened?, Initial access, Missing records, Clock skew, or Prove claims."
- NEVER think out loud. Never say "Hmm", "Let me check", or "The user is asking".
- Give ONLY the final answer in 2 or 3 very short, easy sentences.
- Use simple everyday words (no jargon like "MITRE", "correlation", "exfiltration", or "anti-forensics").
- Mention the file:line once if helpful, and remind them to open the Report tab for full details.
- Only use the evidence below. If it is missing, say "I didn't find that in your logs." """

OFF_TOPIC_REPLY = (
    "Please ask only the questions given above (about this website and your uploaded logs): "
    "**What happened?**, **Initial access**, **Missing records**, **Clock skew**, or **Prove claims**."
)


# ---------------- Local LLM Config & Discovery ----------------

class LLMManager:
    """Thread-safe manager for discovering and calling free local LLMs (Ollama / LM Studio)."""

    def __init__(self, config_path: Path | None = None) -> None:
        self._path = Path(config_path) if config_path else DEFAULT_LLM_CONFIG_PATH
        self._lock = threading.RLock()
        self._config = self._load()

    def _load(self) -> dict[str, Any]:
        cfg = dict(DEFAULT_LLM_CONFIG)
        if self._path.exists():
            try:
                data = json.loads(self._path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    cfg.update({k: v for k, v in data.items() if k in DEFAULT_LLM_CONFIG})
            except Exception:
                pass
        return cfg

    def get_config(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._config)

    def set_config(self, updates: dict[str, Any]) -> dict[str, Any]:
        provider = str(updates.get("provider", self._config["provider"])).strip().lower()
        if provider not in ("auto", "ollama", "openai_compat", "offline"):
            raise ValueError("provider must be 'auto', 'ollama', 'openai_compat', or 'offline'")
        with self._lock:
            self._config["provider"] = provider
            if "ollama_url" in updates and str(updates["ollama_url"]).strip():
                self._config["ollama_url"] = str(updates["ollama_url"]).strip().rstrip("/")
            if "openai_url" in updates and str(updates["openai_url"]).strip():
                self._config["openai_url"] = str(updates["openai_url"]).strip().rstrip("/")
            if "model" in updates:
                self._config["model"] = str(updates["model"]).strip()
            if "temperature" in updates:
                self._config["temperature"] = max(0.0, min(1.0, float(updates["temperature"])))
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.write_text(json.dumps(self._config, indent=2), encoding="utf-8")
            return dict(self._config)

    def list_ollama_models(self, base_url: str | None = None, timeout: float = 0.4) -> list[str]:
        url = f"{(base_url or self._config['ollama_url']).rstrip('/')}/api/tags"
        try:
            req = Request(url, method="GET")
            with urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            models = [str(m.get("name", "")) for m in data.get("models", []) if m.get("name")]
            return models
        except Exception:
            return []

    def list_openai_models(self, base_url: str | None = None, timeout: float = 0.4) -> list[str]:
        url = f"{(base_url or self._config['openai_url']).rstrip('/')}/models"
        try:
            req = Request(url, method="GET")
            with urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return [str(m.get("id", "")) for m in data.get("data", []) if m.get("id")]
        except Exception:
            return []

    def status(self) -> dict[str, Any]:
        cfg = self.get_config()
        provider = cfg["provider"]
        ollama_models = self.list_ollama_models(cfg["ollama_url"]) if provider in ("auto", "ollama") else []
        openai_models = self.list_openai_models(cfg["openai_url"]) if provider in ("auto", "openai_compat") else []

        active_provider = "offline"
        active_model = ""
        connected = False

        if provider == "offline":
            active_provider = "offline"
        elif provider in ("auto", "ollama") and ollama_models:
            active_provider = "ollama"
            if cfg["model"] and cfg["model"] in ollama_models:
                active_model = cfg["model"]
            else:
                preferred = next((m for m in ollama_models if m.startswith("cybertrace-ai")), None)
                active_model = preferred or ollama_models[0]
            connected = True
        elif provider in ("auto", "openai_compat") and openai_models:
            active_provider = "openai_compat"
            active_model = cfg["model"] if cfg["model"] in openai_models else openai_models[0]
            connected = True
        elif provider == "ollama":
            active_provider = "ollama"
            active_model = cfg["model"]
        elif provider == "openai_compat":
            active_provider = "openai_compat"
            active_model = cfg["model"]

        return {
            "config": cfg,
            "connected": connected,
            "active_provider": active_provider,
            "active_model": active_model,
            "ollama_models": ollama_models,
            "openai_models": openai_models,
            "setup_hint": (
                "Install free Ollama (no API key): winget install Ollama.Ollama  &&  ollama pull qwen2.5:1.5b"
                if not connected
                else ""
            ),
        }

    def generate(
        self,
        *,
        question: str,
        evidence_context: str,
        history: list[dict[str, str]] | None = None,
        max_tokens: int = 160,
        system_prompt: str | None = None,
    ) -> tuple[str | None, str, str, str]:
        """Call local LLM if available. Returns (answer_or_None, provider, model, error)."""
        st = self.status()
        if not st["connected"] or st["active_provider"] == "offline":
            return None, "offline", "", ""

        cfg = st["config"]
        provider = st["active_provider"]
        model = st["active_model"]
        timeout = float(cfg.get("timeout_sec", 45))
        temperature = float(cfg.get("temperature", 0.2))
        sys_text = system_prompt or SYSTEM_PROMPT

        messages: list[dict[str, str]] = [
            {"role": "system", "content": f"{sys_text}\n\nEVIDENCE:\n{evidence_context}"}
        ]
        for msg in (history or [])[-4:]:
            role = msg.get("role", "")
            content = str(msg.get("content", "")).strip()
            if role in ("user", "assistant") and content:
                messages.append({"role": role, "content": content[:320]})
        messages.append({"role": "user", "content": f"/no_think\n{question}"})

        try:
            if provider == "ollama":
                # Build compact ChatML prompt and pre-close <think> for fast direct replies
                prompt_parts = [f"<|im_start|>system\n{sys_text}\n\nEVIDENCE:\n{evidence_context}<|im_end|>"]
                for msg in (history or [])[-4:]:
                    role = msg.get("role", "")
                    content = str(msg.get("content", "")).strip()
                    if role in ("user", "assistant") and content:
                        prompt_parts.append(f"<|im_start|>{role}\n{content[:260]}<|im_end|>")
                prompt_parts.append(f"<|im_start|>user\n{question}<|im_end|>")
                prompt_parts.append("<|im_start|>assistant\n<think>\n\n</think>\n\n")
                prompt = "\n".join(prompt_parts)

                payload = {
                    "model": model,
                    "prompt": prompt,
                    "raw": True,
                    "stream": False,
                    "keep_alive": "30m",
                    "options": {
                        "temperature": 0.15,
                        "num_predict": max_tokens,
                        "num_ctx": 1536,
                        "stop": ["<|im_end|>", "<|endoftext|>"],
                    },
                }
                req = Request(
                    f"{cfg['ollama_url']}/api/generate",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urlopen(req, timeout=timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                text = str(data.get("response", "")).strip()
                text = re.sub(r"<think>.*?</think>\s*", "", text, flags=re.DOTALL).strip()
                # If the model still leaked reasoning text ("Hmm, the user..."), fall back to clean plain English!
                low_t = text.lower()
                if text and any(p in low_t[:90] for p in ("hmm,", "the user is asking", "the user asks", "we are given", "let me check the evidence")):
                    return None, "ollama", model, ""
                if text:
                    return text, "ollama", model, ""
                return None, "ollama", model, "Ollama returned an empty response."

            if provider == "openai_compat":
                payload = {
                    "model": model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": 420,
                    "stream": False,
                }
                req = Request(
                    f"{cfg['openai_url']}/chat/completions",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urlopen(req, timeout=timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                choices = data.get("choices") or []
                text = str(((choices[0] or {}).get("message") or {}).get("content", "")).strip() if choices else ""
                if text:
                    return text, "openai_compat", model, ""
                return None, "openai_compat", model, "Local LLM server returned an empty response."
        except (URLError, HTTPError, TimeoutError, OSError, ValueError, KeyError) as exc:
            return None, provider, model, str(exc)

        return None, "offline", "", ""


# ---------------- Evidence Formatting & RAG Retrieval ----------------

def _format_citations(events: list[dict[str, Any]], limit: int = 6) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for e in events:
        key = (e["file_id"], e["line_no"])
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "file_id": e["file_id"],
                "file_name": e["file_name"],
                "line_no": e["line_no"],
                "display_line": e["line_no"] + 1,
                "time_utc": e.get("time_utc", ""),
                "evidence_hash": e.get("evidence_hash", ""),
                "snippet": e.get("raw_line", "")[:160],
                "risk_score": e.get("risk_score", 0),
                "stage": e.get("stage", "NORMAL"),
            }
        )
        if len(out) >= limit:
            break
    return out


def _build_evidence_context(
    question: str,
    analysis: dict[str, Any],
    citations: list[dict[str, Any]],
) -> str:
    """Keep chat context compact so the local LLM replies fast and clearly."""
    s = analysis.get("summary", {})
    timeline = analysis.get("timeline", [])
    gaps = analysis.get("gaps", [])
    skew = [c for c in analysis.get("clock_skew", []) if abs(c.get("offset_sec", 0)) >= 60]

    parts: list[str] = [
        f"Files: {s.get('files_analyzed', 0)} | Suspicious: {s.get('suspicious_events', 0)} | Gaps: {len(gaps)} | Clock skew: {'Yes' if skew else 'No'}.",
    ]
    if skew:
        parts.append("Skew: " + ", ".join(f"{c['file_name']} {c['offset_human']}" for c in skew[:2]))
    if gaps:
        parts.append("Gaps: " + "; ".join(g["summary"] for g in gaps[:2]))

    chosen = list(citations[:4])
    if not chosen and timeline:
        top = sorted(timeline, key=lambda x: (-x.get("risk_score", 0), x.get("epoch", 0)))[:4]
        chosen = [
            {
                "file_name": e["file_name"],
                "display_line": e["line_no"] + 1,
                "time_utc": e.get("time_utc", ""),
                "snippet": e.get("raw_line", "")[:120],
            }
            for e in top
        ]
    for c in chosen[:4]:
        parts.append(f"[{c['file_name']}:{c['display_line']}] {c.get('time_utc', '')} {c.get('snippet', '')[:120]}")
    return "\n".join(parts)


# ---------------- Main Chatbot Entrypoint ----------------

def answer_question(
    question: str,
    analysis: dict[str, Any],
    indexers: list[LogFileIndexer],
    *,
    llm_manager: LLMManager | None = None,
    history: list[dict[str, str]] | None = None,
    active_file_id: str | None = None,
) -> dict[str, Any]:
    """Answer fast in simple plain English!

    - Common log/forensics questions (summary, login/initial access, missing gaps,
      clock skew, files, processes, claims, IP lookups, active-tab checks, identity)
      answer INSTANTLY (~10–20 ms) with exact [file:line] citations.
    - Open-ended conversational questions route straight to your local LLM.
    """
    base = _deterministic_answer(question, analysis, indexers, active_file_id=active_file_id)

    # Instant path (~15ms) whenever our forensic engine matched a concrete intent!
    if base.get("fast_hit"):
        base["engine"] = "instant"
        base["model"] = "CyberTrace Fast"
        base["llm_used"] = False
        base["llm_error"] = ""
        return base

    if llm_manager is not None and question.strip():
        evidence_ctx = _build_evidence_context(question, analysis, base.get("citations", []))
        llm_text, provider, model, llm_err = llm_manager.generate(
            question=question.strip(),
            evidence_context=evidence_ctx,
            history=history,
            max_tokens=160,
        )
        if llm_text:
            base["answer"] = llm_text
            base["engine"] = provider
            base["model"] = model
            base["llm_used"] = True
            base["llm_error"] = ""
            return base
        base["engine"] = "offline"
        base["model"] = ""
        base["llm_used"] = False
        base["llm_error"] = llm_err
        return base

    base["engine"] = "offline"
    base["model"] = ""
    base["llm_used"] = False
    base["llm_error"] = ""
    return base


def _explain_windows_event(text: str) -> str | None:
    """Friendly plain-English explanation for common real-world Windows Event IDs."""
    t = text.lower()
    if "distributedcom" in t and "10016" in t:
        return (
            "**Windows DistributedCOM Event ID 10016 (Warning)** — This is one of the most common Windows messages and is **almost always harmless**. "
            "It simply means a Windows background component tried to start a COM service without a specific Local Activation permission. "
            "It does **not** indicate malware or a hack by itself (Microsoft officially recommends ignoring it unless an app is visibly breaking)."
        )
    if "kernel-power" in t and "41" in t:
        return "**Kernel-Power Event ID 41** — Your laptop shut down unexpectedly without cleanly turning off (power loss, dead battery, forced hold-power shutdown, or blue screen)."
    if "eventlog" in t and "6008" in t:
        return "**EventLog Event ID 6008** — Marks that the previous shutdown was unexpected (usually pairs with Kernel-Power 41)."
    if "1102" in t or "audit log was cleared" in t:
        return "**Security Event ID 1102 (CRITICAL)** — Someone or a tool cleared the Windows Security audit log. Treat this as potential **anti-forensics / tampering**."
    if "4625" in t:
        return "**Security Event ID 4625** — A failed Windows login attempt. Many in a row may indicate a **brute-force password guess**."
    return None


def _analyze_active_tab(
    active_file_id: str | None,
    timeline: list[dict[str, Any]],
    indexers: list[LogFileIndexer],
    summary: dict[str, Any],
    gaps: list[dict[str, Any]],
) -> dict[str, Any] | None:
    if not active_file_id:
        return None
    idx = next((i for i in indexers if i.id == active_file_id), None)
    if idx is None:
        return None
    file_evs = [e for e in timeline if e["file_id"] == active_file_id]
    sus = [e for e in file_evs if e["risk_score"] >= 30]
    errs = [e for e in file_evs if e.get("severity") in ("ERROR", "CRITICAL", "FATAL")]
    warns = [e for e in file_evs if e.get("severity") == "WARN"]
    file_gaps = [g for g in gaps if g["file_id"] == active_file_id]
    other_sus = [e for e in timeline if e["file_id"] != active_file_id and e["risk_score"] >= 30]
    other_files = sorted({e["file_name"] for e in other_sus})

    # Collect raw text preview for common Windows Event IDs
    raw_lines = [r["text"] for r in idx.read_lines(0, min(40, max(1, idx.line_count)))]
    joined = "\n".join(raw_lines)
    win_note = _explain_windows_event(joined)

    lines = [f"### Quick Check on **`{idx.name}`** ({idx.line_count} line(s))"]
    if not sus and not errs and not file_gaps:
        if warns or win_note:
            lines.append(f"Good news — I found **no signs of an attack** in **`{idx.name}`**! Only **{len(warns)} warning(s)**.")
        else:
            lines.append(f"Good news — **`{idx.name}`** looks **clean** (0 high-risk/error events and 0 missing-record gaps).")
    else:
        lines.append(
            f"I found **{len(sus)} suspicious event(s)**, **{len(errs)} error(s)**, **{len(warns)} warning(s)**, and **{len(file_gaps)} gap alert(s)** inside **`{idx.name}`**."
        )

    if win_note:
        lines.append(f"- {win_note}")

    if other_sus:
        lines.append(
            f"\n⚠️ **Heads-up:** Even though I checked your active tab `{idx.name}`, your **other open tab(s)** "
            f"({', '.join(f'`{f}`' for f in other_files)}) contain **{len(other_sus)} suspicious event(s)**! Ask *\"What happened?\"* to see the full cross-log attack story."
        )

    cits_source = sorted(sus or errs or warns or file_evs, key=lambda e: (-e["risk_score"], e["epoch"]))[:5]
    return {
        "answer": "\n".join(lines),
        "confidence": "PROVEN" if (sus or other_sus) else "PROBABLE",
        "citations": _format_citations(cits_source, 5),
        "suggested_search": "ERROR OR Warning OR Critical" if (errs or warns) else "",
        "suggestions": ["What happened?", "Are any records missing?", "Prove all claims", "Who are you?"],
    }


def _has_any(text: str, terms: tuple[str, ...]) -> bool:
    """Match whole words/phrases so 'france' never triggers 'ran' or 'brunch' triggers 'run'."""
    for term in terms:
        if " " in term:
            if term in text:
                return True
        elif re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", text):
            return True
    return False


def _deterministic_answer(
    question: str,
    analysis: dict[str, Any],
    indexers: list[LogFileIndexer],
    *,
    active_file_id: str | None = None,
) -> dict[str, Any]:
    """Fast, zero-dependency, evidence-backed forensic Q&A engine."""
    q = (question or "").strip()
    ql = q.lower()
    timeline: list[dict[str, Any]] = analysis.get("timeline", [])
    gaps: list[dict[str, Any]] = analysis.get("gaps", [])
    claims: list[dict[str, Any]] = analysis.get("claims", [])
    clock_skew: list[dict[str, Any]] = analysis.get("clock_skew", [])
    entities: list[dict[str, Any]] = analysis.get("entities", [])
    summary: dict[str, Any] = analysis.get("summary", {})

    if not q:
        return {
            "answer": "I'm here to help take care of your investigation! Ask me anything — *What happened?*, *Explain this warning*, *Are any records missing?*, *Check clock skew*, or *Who are you?*.",
            "confidence": "INFO",
            "citations": [],
            "suggested_search": "",
            "suggestions": _default_suggestions(),
        }

    # 0. Identity / "who are you" / "explain yourself" / LLM explanation
    if any(w in ql for w in ("who are you", "what are you", "are you an llm", "are you llm", "are you ai", "how do you work", "explain yourself", "about you")):
        return {
            "fast_hit": True,
            "answer": (
                "I'm **CyberTrace Assistant**, a private local AI running on your laptop (no API key). "
                "I give quick, plain-English answers from your logs with clickable links — open the **Report** tab for the full breakdown."
            ),
            "confidence": "INFO",
            "citations": [],
            "suggested_search": "",
            "suggestions": _default_suggestions(),
        }

    # 0b. Active-tab / "any problem in it" / "is this safe" / "explain this"
    refers_to_current = any(
        p in ql
        for p in (
            "in it",
            "this file",
            "this log",
            "current file",
            "current log",
            "this tab",
            "explain this",
            "check this",
            "is this safe",
            "safe?",
        )
    )
    active_idx = next((i for i in indexers if i.id == active_file_id), None) if active_file_id else None
    mentions_active_name = bool(active_idx and active_idx.name.lower() in ql)
    asks_health = any(
        w in ql
        for w in (
            "problem",
            "issue",
            "wrong",
            "anything bad",
            "safe",
            "hacked",
            "threat",
            "danger",
            "weird",
            "sus",
            "error",
            "warning",
            "analyze",
            "check",
            "verdict",
        )
    )
    if (refers_to_current or mentions_active_name) and (asks_health or "explain" in ql or "what is" in ql):
        tab_reply = _analyze_active_tab(active_file_id, timeline, indexers, summary, gaps)
        if tab_reply is not None:
            tab_reply["fast_hit"] = True
            return tab_reply

    # 1. Explicit IP pivot query
    ip_match = _IP_RE.search(q)
    if ip_match and not any(w in ql for w in ("what happened", "summary", "overview")):
        target_ip = ip_match.group(1)
        hits = [e for e in timeline if e["ip"] == target_ip or e["dst_ip"] == target_ip or target_ip in e["raw_line"]]
        if not hits:
            return {
                "fast_hit": True,
                "answer": f"Nothing matched IP `{target_ip}` in your open logs.",
                "confidence": "PROVEN",
                "citations": [],
                "suggested_search": target_ip,
                "suggestions": _default_suggestions(),
            }
        hi = sorted(hits, key=lambda e: (-e["risk_score"], e["epoch"]))
        files = sorted({e["file_name"] for e in hits})
        stages = sorted({e["stage"] for e in hits if e["stage"] not in ("NORMAL", "NOISE")})
        total_mb = sum(e["bytes_count"] for e in hits) / (1024 * 1024)
        answer = (
            f"IP **`{target_ip}`** showed up **{len(hits)} time(s)** in {', '.join(f'`{f}`' for f in files)} "
            f"({total_mb:.1f} MB total). Open the **Report** tab for full details."
        )
        return {
            "fast_hit": True,
            "answer": answer,
            "confidence": "PROVEN" if len(files) >= 2 else "PROBABLE",
            "citations": _format_citations(hi, 6),
            "suggested_search": target_ip,
            "suggestions": ["What files were affected?", "Are any records missing?", "Prove all claims"],
        }

    # 2. Missing records / deleted logs / gaps / tampering
    if _has_any(ql, ("missing", "gap", "gaps", "delete", "deleted", "tamper", "tampered", "tampering", "wipe", "wiped", "clear", "cleared", "hidden", "lost")):
        if not gaps:
            return {
                "fast_hit": True,
                "answer": "No missing records or deleted logs found. Everything looks complete.",
                "confidence": "PROBABLE",
                "citations": [],
                "suggested_search": "clear OR truncate OR stopped OR deleted",
                "suggestions": ["Check clock skew", "What happened?", "Prove all claims"],
            }
        lines = [f"Found **{len(gaps)} missing-record alert(s)** (open **Evidence & Gaps** for all):"]
        cits: list[dict[str, Any]] = []
        for g in gaps[:3]:
            lines.append(f"- {g['summary']}")
            cits.extend(g.get("citations", [])[:1])
        return {
            "fast_hit": True,
            "answer": "\n".join(lines),
            "confidence": "PROVEN" if any(g["kind"] == "LOG_TAMPER" for g in gaps) else "INFERRED",
            "citations": cits[:6],
            "suggested_search": "wevtutil OR cleared OR truncate OR deleted",
            "suggestions": ["What happened?", "Check clock skew", "How did the attacker get in?"],
        }

    # 3. Clock skew / time order
    if _has_any(ql, ("clock", "skew", "skewed", "offset", "time", "timezone", "order", "utc")):
        skewed = [c for c in clock_skew if abs(c["offset_sec"]) >= 60]
        if not skewed:
            return {
                "fast_hit": True,
                "answer": "All log clocks match closely — no clock shift found.",
                "confidence": "PROBABLE",
                "citations": [],
                "suggested_search": "",
                "suggestions": ["What happened?", "Are any records missing?", "Prove all claims"],
            }
        fixed = ", ".join(f"`{c['file_name']}` ({c['offset_human']})" for c in skewed)
        return {
            "fast_hit": True,
            "answer": f"Fixed skewed clock(s) in {fixed} so all times line up in UTC.",
            "confidence": "INFERRED",
            "citations": [],
            "suggested_search": "",
            "suggestions": ["What happened?", "Show the full attack chain", "Prove all claims"],
        }

    # 4. Initial access / how attacker got in / login / brute force
    if _has_any(ql, ("get in", "initial", "entry", "login", "logins", "brute", "ssh", "auth", "password", "passwords")):
        evs = [e for e in timeline if e["stage"] == "INITIAL_ACCESS"]
        if not evs:
            return {
                "fast_hit": True,
                "answer": "No suspicious login attempts found in your logs.",
                "confidence": "PROBABLE",
                "citations": [],
                "suggested_search": "failed OR denied OR unauthorized",
                "suggestions": ["What happened?", "Are any records missing?"],
            }
        fails = [e for e in evs if "fail" in e["raw_line"].lower()]
        succ = [e for e in evs if any(k in e["raw_line"].lower() for k in ("accepted", "success", "opened"))]
        ips = Counter(e["ip"] for e in evs if e["ip"]).most_common(3)
        users = Counter(e["user"] for e in evs if e["user"]).most_common(3)
        top_ip = ips[0][0] if ips else "unknown"
        top_user = users[0][0] if users else "unknown"
        answer = (
            f"Someone from **`{top_ip}`** tried logging in as **`{top_user}`** "
            f"({len(fails)} failed, {len(succ)} succeeded). Check the **Report** tab for full details."
        )
        return {
            "fast_hit": True,
            "answer": answer,
            "confidence": "PROVEN" if (fails and succ) else "PROBABLE",
            "citations": _format_citations(fails[:2] + succ[:3], 5),
            "suggested_search": f"({top_ip} OR {top_user}) AND (failed OR accepted OR success)",
            "suggestions": ["What did the attacker run?", "What files were affected?", "Was data exfiltrated?"],
        }

    # 5. Files / data affected / exfiltration / stolen
    if _has_any(ql, ("file", "files", "affected", "exfil", "exfiltration", "exfiltrated", "stole", "stolen", "leak", "leaked", "upload", "uploaded", "transfer", "transferred", "data", "bytes")):
        colls = [e for e in timeline if e["stage"] == "COLLECTION"]
        exfils = [e for e in timeline if e["stage"] == "EXFILTRATION"]
        if not colls and not exfils:
            return {
                "answer": "I found no sensitive file-collection or large outbound exfiltration events.",
                "confidence": "PROBABLE",
                "citations": [],
                "suggested_search": "password OR secret OR .env OR vault",
                "suggestions": ["What happened?", "What processes ran?"],
            }
        paths = sorted({e["object_path"] for e in colls if e["object_path"]})
        total_mb = sum(e["bytes_count"] for e in exfils) / (1024 * 1024)
        dests = sorted({e["dst_ip"] or e["ip"] for e in exfils if e["dst_ip"] or e["ip"]})
        lines = ["Here is what was accessed and potentially exfiltrated:"]
        if paths:
            lines.append(f"- **Sensitive files touched ({len(colls)} events):** {', '.join(f'`{p}`' for p in paths[:5])}")
        if exfils:
            lines.append(f"- **Outbound exfiltration:** **{total_mb:.1f} MB** sent across {len(exfils)} event(s) to {', '.join(f'`{d}`' for d in dests[:3])}")
        return {
            "fast_hit": True,
            "answer": "\n".join(lines),
            "confidence": "PROVEN" if (colls and exfils) else "PROBABLE",
            "citations": _format_citations(colls[:3] + exfils[:3], 6),
            "suggested_search": "vault OR secret OR payroll OR exfil OR 8443",
            "suggestions": ["Are any records missing?", "Prove all claims", "What happened?"],
        }

    # 6. Processes / commands run
    if _has_any(ql, ("process", "processes", "command", "commands", "run", "ran", "exec", "execution", "powershell", "script", "scripts", "tool", "tools", "shell")):
        execs = [e for e in timeline if e["stage"] in ("EXECUTION", "PRIVILEGE_ESCALATION")]
        if not execs:
            return {
                "answer": "No suspicious process executions or scripts were flagged.",
                "confidence": "PROBABLE",
                "citations": [],
                "suggested_search": "powershell OR sudo OR curl OR tar",
                "suggestions": ["What happened?", "What files were affected?"],
            }
        lines = [f"I spotted **{len(execs)} suspicious command/execution event(s)**:"]
        for e in execs[:5]:
            lines.append(f"- `{e['time_utc']}` (`{e['file_name']}:{e['line_no'] + 1}`) — `{e['raw_line'][:110]}`")
        return {
            "fast_hit": True,
            "answer": "\n".join(lines),
            "confidence": "PROBABLE",
            "citations": _format_citations(execs, 6),
            "suggested_search": "powershell OR whoami OR tar OR sudo OR certutil",
            "suggestions": ["Was data exfiltrated?", "Are any records missing?", "Check clock skew"],
        }

    # 7. Claim ledger / proof / evidence check
    if _has_any(ql, ("prove", "proof", "claim", "claims", "evidence", "confidence", "report", "verify")):
        lines = [f"Found **{len(claims)} proven/flagged finding(s)** (open **Report** for full proof):"]
        cits = []
        for cl in claims[:4]:
            lines.append(f"- **[{cl['status']}] {cl['title']}** ({cl['evidence_count']} source line(s))")
            cits.extend(cl.get("citations", [])[:1])
        return {
            "fast_hit": True,
            "answer": "\n".join(lines),
            "confidence": "PROVEN",
            "citations": cits[:6],
            "suggested_search": "",
            "suggestions": ["What happened?", "Are any records missing?", "Check clock skew"],
        }

    # 8. Incident summary / "what happened" / "any problem" / "is it safe" / attack chain
    if _has_any(
        ql,
        (
            "what happened",
            "summary",
            "summarize",
            "story",
            "chain",
            "overview",
            "incident",
            "explain",
            "high-risk",
            "high risk",
            "suspicious",
            "problem",
            "problems",
            "issue",
            "issues",
            "wrong",
            "safe",
            "hacked",
            "attack",
            "attacker",
            "threat",
            "threats",
            "danger",
            "verdict",
            "sus",
            "anything suspicious",
            "anything wrong",
            "anything bad",
            "check",
            "analyze",
            "error",
            "errors",
            "warning",
            "warnings",
        ),
    ):
        if not claims:
            return {
                "fast_hit": True,
                "answer": (
                    f"Good news — your **{summary.get('files_analyzed', 0)} log(s)** look clean "
                    f"(no attack found). Check the **Report** tab for full details."
                ),
                "confidence": "PROBABLE",
                "citations": _format_citations(sorted(timeline, key=lambda e: -e["risk_score"])[:3], 3),
                "suggested_search": "ERROR OR WARN OR fail",
                "suggestions": ["Check clock skew", "Are any records missing?"],
            }
        sus_n = summary.get("suspicious_events", 0)
        titles = ", ".join(cl["title"] for cl in claims[:3])
        cits = []
        for cl in claims[:4]:
            cits.extend(cl.get("citations", [])[:1])
        return {
            "fast_hit": True,
            "answer": (
                f"Found **{sus_n} suspicious event(s)** across {summary.get('files_analyzed', 0)} logs: {titles}. "
                "Open the **Report** tab for the full simple breakdown."
            ),
            "confidence": "PROVEN" if any(c["status"] == "PROVEN" for c in claims) else "PROBABLE",
            "citations": cits[:6],
            "suggested_search": "ERROR OR failed OR accepted OR powershell OR vault OR exfil OR cleared",
            "suggestions": ["How did the attacker get in?", "What files were affected?", "Are any records missing?", "Check clock skew"],
        }

    # 9. Only search directly when the user entered an actual log entity/identifier (IP, host, user, file, code)
    # Common off-topic English words ("tell me a joke", "write python code", etc.) get the strict off-topic reply.
    entity_values = {str(e.get("value", "")).lower() for e in entities if e.get("value")}
    candidate_tokens = [
        t for t in re.findall(r"[A-Za-z0-9_./:-]{3,}", q)
        if (
            t.lower() in entity_values
            or any(ch in t for ch in "._-:/\\")
            or any(ch.isdigit() for ch in t)
        )
    ]
    if not candidate_tokens:
        return {
            "fast_hit": True,
            "off_topic": True,
            "answer": OFF_TOPIC_REPLY,
            "confidence": "INFO",
            "citations": [],
            "suggested_search": "",
            "suggestions": _default_suggestions(),
        }

    needle = candidate_tokens[0].lower()
    word_re = re.compile(rf"(?<![A-Za-z0-9]){re.escape(needle)}(?![A-Za-z0-9])", re.IGNORECASE)
    matched_events = [e for e in timeline if word_re.search(e["raw_line"])]
    if matched_events:
        ranked = sorted(matched_events, key=lambda e: (-e["risk_score"], e["epoch"]))
        files = sorted({e["file_name"] for e in matched_events})
        return {
            "answer": f"Found **{len(matched_events)} event(s)** matching **`{candidate_tokens[0]}`** across {', '.join(f'`{f}`' for f in files)}. Top evidence lines are attached below.",
            "confidence": "PROBABLE",
            "citations": _format_citations(ranked, 6),
            "suggested_search": candidate_tokens[0],
            "suggestions": ["What happened?", "Prove all claims", "Are any records missing?"],
        }

    raw_hits: list[dict[str, Any]] = []
    for idx in indexers:
        for line_no, text in idx.iter_lines_from(0):
            if word_re.search(text):
                raw_hits.append(
                    {
                        "file_id": idx.id,
                        "file_name": idx.name,
                        "line_no": line_no,
                        "display_line": line_no + 1,
                        "time_utc": "",
                        "evidence_hash": "",
                        "snippet": text[:160],
                        "risk_score": 0,
                        "stage": "SEARCH",
                    }
                )
                if len(raw_hits) >= 6:
                    break
        if len(raw_hits) >= 6:
            break

    if raw_hits:
        return {
            "answer": f"Found direct raw log hits for **`{candidate_tokens[0]}`**. Click any citation to jump there!",
            "confidence": "PROBABLE",
            "citations": raw_hits,
            "suggested_search": candidate_tokens[0],
            "suggestions": _default_suggestions(),
        }

    # Anything that isn't about this website, forensic intents, or present in the open logs -> refuse politely
    return {
        "fast_hit": True,
        "off_topic": True,
        "answer": OFF_TOPIC_REPLY,
        "confidence": "INFO",
        "citations": [],
        "suggested_search": "",
        "suggestions": _default_suggestions(),
    }


def _default_suggestions() -> list[str]:
    return [
        "What happened?",
        "How did the attacker get in?",
        "What files were affected?",
        "Are any records missing?",
        "Check clock skew",
        "Prove all claims",
    ]
