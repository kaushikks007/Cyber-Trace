"""Serve your fine-tuned Digital Forensics LoRA adapter (`training/cybertrace_lora`)
as an OpenAI-compatible local server at http://127.0.0.1:1234/v1!

Run with the ML Python interpreter:
    C:\\Users\\kaush\\AppData\\Local\\Python\\bin\\python.exe training\\serve_lora_api.py

Then in CyberMind -> Assistant Settings (gear icon):
    AI Engine Mode: OpenAI-Compatible Local (LM Studio / llama.cpp)
    OpenAI-Compatible URL: http://127.0.0.1:1234/v1
    Model Name: cybertrace-forensics-lora
"""
from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TOKENIZERS_PARALLELISM"] = "false"

from unsloth import FastLanguageModel

BASE_MODEL = "unsloth/Qwen3-1.7B-unsloth-bnb-4bit"
ADAPTER_DIR = Path(__file__).resolve().parent / "cybertrace_lora"
SERVED_MODEL_ID = "cybertrace-forensics-lora"
HOST = "127.0.0.1"
PORT = 1234

print(f"Loading fine-tuned adapter from {ADAPTER_DIR} ...")
model, tokenizer = FastLanguageModel.from_pretrained(
    model_name=str(ADAPTER_DIR),
    max_seq_length=1024,
    load_in_4bit=True,
    local_files_only=True,
)
FastLanguageModel.for_inference(model)
_gen_lock = threading.Lock()
print(f"Ready! Serving {SERVED_MODEL_ID} at http://{HOST}:{PORT}/v1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        return

    def _json(self, payload: dict, status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path.rstrip("/") in ("/v1/models", "/models"):
            self._json({"object": "list", "data": [{"id": SERVED_MODEL_ID, "object": "model"}]})
            return
        self._json({"status": "ok", "model": SERVED_MODEL_ID})

    def do_POST(self) -> None:
        if self.path.rstrip("/") not in ("/v1/chat/completions", "/chat/completions"):
            self._json({"error": "Not found"}, 404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        messages = body.get("messages", [])
        max_tokens = int(body.get("max_tokens", 320))
        temperature = max(0.05, float(body.get("temperature", 0.2)))

        prompt = tokenizer.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=True, enable_thinking=False
        )
        with _gen_lock:
            inputs = tokenizer(prompt, return_tensors="pt").to("cuda")
            out = model.generate(
                **inputs,
                max_new_tokens=max_tokens,
                temperature=temperature,
                do_sample=True,
            )
            reply = tokenizer.decode(out[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True).strip()

        self._json(
            {
                "id": f"chatcmpl-{int(time.time())}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": SERVED_MODEL_ID,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": reply},
                        "finish_reason": "stop",
                    }
                ],
            }
        )


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping local LoRA server...")
        server.server_close()
