"""Realistic multi-format log generator and live tail simulator for klogg-next."""
from __future__ import annotations

import argparse
import json
import random
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

SERVICES = ["api-gateway", "auth-svc", "billing", "worker-pool", "search-idx", "cache-proxy", "scheduler"]
USERS = ["alice", "bob", "carol", "dave", "svc-backup", "svc-ci", "eve", "frank"]
IPS = ["10.0.1.14", "10.0.1.27", "10.0.4.88", "172.16.8.12", "192.168.10.42", "203.0.113.9"]
PATHS = ["/api/v1/login", "/api/v1/orders", "/api/v1/search", "/healthz", "/metrics", "/api/v1/export", "/api/v1/profile"]


def _format_line(rng: random.Random, ts: datetime, seq: int) -> str:
    ts_str = ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"
    svc = rng.choice(SERVICES)
    ip = rng.choice(IPS)
    user = rng.choice(USERS)
    path = rng.choice(PATHS)
    roll = rng.random()

    if roll < 0.08:
        err = rng.choice([
            f"connection refused to db-primary:5432 (attempt {rng.randint(1, 5)})",
            f"timeout waiting for upstream {svc} after {rng.randint(3000, 15000)}ms",
            f"NullPointerException in OrderProcessor.handle(req_id=req-{seq})",
            f"token verification failed for user={user} from ip={ip}",
            f"disk quota threshold exceeded on /var/log/{svc}",
        ])
        return f"{ts_str} ERROR [{svc}] {err} status=500 path={path} ip={ip}"
    if roll < 0.16:
        msg = rng.choice([
            f"slow query detected ({rng.randint(450, 2900)}ms) table=events",
            f"retry scheduled for job={seq} backoff={rng.randint(2, 30)}s",
            f"deprecated endpoint invoked path={path} user={user}",
            f"rate limit approaching for ip={ip} status=429",
        ])
        return f"{ts_str} WARN  [{svc}] {msg}"
    if roll < 0.28:
        payload = {
            "ts": ts_str,
            "level": "INFO" if rng.random() > 0.2 else "DEBUG",
            "service": svc,
            "user": user,
            "ip": ip,
            "method": rng.choice(["GET", "POST", "PUT", "DELETE"]),
            "path": path,
            "status": rng.choice([200, 200, 201, 204, 400, 404, 502]),
            "latency_ms": rng.randint(4, 380),
            "req_id": f"req-{seq:06d}",
        }
        return json.dumps(payload)
    if roll < 0.42:
        return f"{ts_str} DEBUG [{svc}] cache_hit={rng.choice(['true', 'false'])} key=usr:{user} ttl={rng.randint(10, 600)}s"
    if path == "/healthz":
        return f"{ts_str} INFO  [{svc}] healthcheck ok status=200 latency=1ms ip={ip}"
    return f"{ts_str} INFO  [{svc}] request completed method=GET path={path} user={user} ip={ip} status=200 latency={rng.randint(5, 180)}ms"


def generate_log(output_path: Path, lines: int = 50_000, seed: int = 42) -> Path:
    rng = random.Random(seed)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    start_ts = datetime.now(timezone.utc) - timedelta(hours=6)
    with output_path.open("w", encoding="utf-8", newline="\n") as fh:
        batch: list[str] = []
        ts = start_ts
        for i in range(lines):
            ts += timedelta(milliseconds=rng.randint(50, 900))
            batch.append(_format_line(rng, ts, i))
            if len(batch) >= 2000:
                fh.write("\n".join(batch) + "\n")
                batch.clear()
        if batch:
            fh.write("\n".join(batch) + "\n")
    return output_path


def tail_simulate(output_path: Path, interval: float = 0.5, count: int = 0) -> None:
    rng = random.Random()
    seq = 900_000
    emitted = 0
    print(f"Appending live log lines to {output_path} every {interval}s (Ctrl+C to stop)...")
    try:
        with output_path.open("a", encoding="utf-8", newline="\n") as fh:
            while count == 0 or emitted < count:
                line = _format_line(rng, datetime.now(timezone.utc), seq)
                fh.write(line + "\n")
                fh.flush()
                seq += 1
                emitted += 1
                time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped live tail simulator.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate sample logs for klogg-next")
    parser.add_argument(
        "output",
        nargs="?",
        default=str(Path(__file__).resolve().parent.parent / "samples" / "demo.log"),
        help="Target log file path",
    )
    parser.add_argument("--lines", type=int, default=50_000, help="Number of lines to generate")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument("--tail", action="store_true", help="Continuously append live lines")
    parser.add_argument("--interval", type=float, default=0.5, help="Seconds between tailed lines")
    args = parser.parse_args()

    out = Path(args.output)
    if not args.tail:
        generate_log(out, lines=args.lines, seed=args.seed)
        size_mb = out.stat().st_size / (1024 * 1024)
        print(f"Generated {args.lines:,} lines -> {out} ({size_mb:.2f} MB)")
    else:
        if not out.exists():
            generate_log(out, lines=min(args.lines, 5000), seed=args.seed)
        tail_simulate(out, interval=args.interval)


if __name__ == "__main__":
    main()
