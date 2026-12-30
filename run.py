"""Single-command launcher for CyberTrace × CyberMind."""
from __future__ import annotations

import argparse
import sys
import threading
import webbrowser
from pathlib import Path

from backend.incident_gen import generate_incident_dataset
from backend.sample_gen import generate_log
from backend.server import serve


def main() -> None:
    parser = argparse.ArgumentParser(description="Launch CyberTrace (CyberMind) Digital Forensics Assistant")
    parser.add_argument("files", nargs="*", help="Log file(s) to open automatically")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765)")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open the web browser")
    parser.add_argument("--demo", action="store_true", help="Generate and open a 50k-line sample log")
    parser.add_argument("--incident", action="store_true", help="Generate and open the 4-log CyberTrace incident")
    args = parser.parse_args()

    initial_files = list(args.files)
    if args.incident:
        paths = generate_incident_dataset()
        initial_files.extend(str(p) for p in paths)
    elif args.demo:
        demo_path = Path(__file__).resolve().parent / "samples" / "demo.log"
        if not demo_path.exists():
            print(f"Generating demo log at {demo_path}...", flush=True)
            generate_log(demo_path, lines=50_000)
        initial_files.append(str(demo_path))

    if not args.no_browser:
        url = f"http://{args.host}:{args.port}"
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    serve(host=args.host, port=args.port, initial_files=initial_files)


if __name__ == "__main__":
    sys.exit(main())
