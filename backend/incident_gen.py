"""Generates a realistic 6-log CyberMind attacked-laptop incident dataset:
1. auth.log           (Auth / Login — Syslog/SSH, UTC, brute force + 18-min silent gap)
2. process.log        (Process / Execution — KV format, +2h07m skewed clock, powershell/tar/wevtutil, seq jump)
3. files.jsonl        (File Activity — JSONL format, UTC, payroll/.env/vault reads, writes, delete)
4. network.log        (Network / Firewall — firewall/mixed format, +05:30 IST offset, 50.9 MB exfil)
5. windows_system.txt (Windows System / Event — real Event Viewer TSV format, DCOM 10016 noise + Event 1102 log clear)
6. app_web.log        (App / Web Logs — Apache/Nginx combined access log, SQLi/path probe + normal traffic)
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ATTACKER_IP = "185.220.101.42"
COMPROMISED_USER = "jdoe"
HOST = "corp-app01"
NORMAL_USERS = ["alice", "bob", "carol", "dave", "svc-web", "svc-backup"]
NORMAL_IPS = ["10.0.1.14", "10.0.1.27", "10.0.2.55", "10.0.3.19", "172.16.4.11"]
NORMAL_PATHS = ["/api/orders", "/api/profile", "/api/search", "/dashboard", "/static/app.js"]


def generate_incident_dataset(out_dir: Path | None = None, noise_per_file: int = 800) -> list[Path]:
    """Write all 6 correlated forensic log files and return their paths."""
    base_dir = out_dir or (Path(__file__).resolve().parent.parent / "samples" / "incident")
    base_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(2026)

    t0 = datetime(2026, 12, 29, 9, 0, 0, tzinfo=timezone.utc)

    auth_lines: list[tuple[datetime, str]] = []
    proc_lines: list[tuple[datetime, str]] = []
    file_lines: list[tuple[datetime, str]] = []
    net_lines: list[tuple[datetime, str]] = []
    sys_lines: list[tuple[datetime, str]] = []
    app_lines: list[tuple[datetime, str]] = []

    # ---- Background normal noise across ~80 minutes ----
    for i in range(noise_per_file):
        dt = t0 + timedelta(seconds=i * 6 + rng.randint(0, 4))
        user = rng.choice(NORMAL_USERS)
        ip = rng.choice(NORMAL_IPS)
        path = rng.choice(NORMAL_PATHS)

        # 1. auth.log (Syslog, UTC)
        if i % 4 == 0:
            sys_ts = dt.strftime("%b %d %H:%M:%S")
            auth_lines.append((dt, f"{sys_ts} {HOST} sshd[{1200 + (i % 50)}]: Accepted publickey for {user} from {ip} port {40000 + i} ssh2"))
        elif i % 3 == 0:
            sys_ts = dt.strftime("%b %d %H:%M:%S")
            auth_lines.append((dt, f"{sys_ts} {HOST} healthcheck[900]: healthcheck ok status=200 user=svc-monitor ip=10.0.0.1"))

        # 2. process.log (KV format, SKEWED +2h 07m clock!)
        skew_dt = dt + timedelta(hours=2, minutes=7)
        if i % 2 == 0:
            proc_lines.append(
                (dt, f"{skew_dt.strftime('%Y-%m-%dT%H:%M:%S')} INFO [{HOST}] seq={i + 1} proc=worker user={user} action=JOB_OK path=/healthz status=200")
            )
        else:
            proc_lines.append(
                (dt, f"{skew_dt.strftime('%Y-%m-%dT%H:%M:%S')} DEBUG [{HOST}] seq={i + 1} proc=nginx user={user} action=SERVE path={path} bytes={rng.randint(800, 12000)}")
            )

        # 3. files.jsonl (JSONL, explicit UTC)
        file_lines.append(
            (
                dt,
                json.dumps(
                    {
                        "ts": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "host": HOST,
                        "user": user,
                        "ip": ip,
                        "level": "INFO",
                        "action": "READ",
                        "file": path if path.endswith(".js") else f"/var/www/cache/item_{i % 30}.dat",
                        "bytes": rng.randint(500, 9000),
                    }
                ),
            )
        )

        # 4. network.log (Firewall/combined, explicit +0530 IST offset!)
        ist_dt = dt + timedelta(hours=5, minutes=30)
        net_lines.append(
            (dt, f"{ist_dt.strftime('%Y-%m-%dT%H:%M:%S+05:30')} INFO [{HOST}] src={ip} dst=10.0.0.5 dpt=443 proto=TCP action=ALLOW bytes={rng.randint(400, 14000)} user={user}")
        )

        # 5. windows_system.txt (Windows Event Viewer TSV noise)
        if i % 8 == 0:
            win_ts = dt.strftime("%d-%m-%Y %H:%M:%S")
            sys_lines.append(
                (dt, f"Information\t{win_ts}\tService Control Manager\t7036\tNone\tThe Windows Update service entered the running state.")
            )
        elif i % 19 == 0:
            win_ts = dt.strftime("%d-%m-%Y %H:%M:%S")
            sys_lines.append(
                (dt, f"Warning\t{win_ts}\tMicrosoft-Windows-DistributedCOM\t10016\tNone\tThe application-specific permission settings do not grant Local Activation permission for the user {HOST}\\{user}.")
            )

        # 6. app_web.log (Apache/Nginx Combined Access Log, +0530 IST)
        ap_ts = ist_dt.strftime("%d/%b/%Y:%H:%M:%S +0530")
        app_lines.append(
            (dt, f'{ip} - {user} [{ap_ts}] "GET {path} HTTP/1.1" 200 {rng.randint(400, 15000)}')
        )

    # ---- Inject Multi-Stage Cyber Attack Chain ----
    # Stage 1: Web Recon + Auth Brute Force -> Login
    for k, probe_path in enumerate(["/admin/.env", "/api/login?user=admin", "/wp-login.php", "/api/secrets"]):
        dt_p = t0 + timedelta(minutes=16, seconds=k * 12)
        ap_ts = (dt_p + timedelta(hours=5, minutes=30)).strftime("%d/%b/%Y:%H:%M:%S +0530")
        app_lines.append(
            (dt_p, f'{ATTACKER_IP} - - [{ap_ts}] "GET {probe_path} HTTP/1.1" 401 {rng.randint(250, 900)}')
        )

    for k in range(6):
        dt = t0 + timedelta(minutes=18, seconds=k * 7)
        sys_ts = dt.strftime("%b %d %H:%M:%S")
        auth_lines.append(
            (dt, f"{sys_ts} {HOST} sshd[4412]: Failed password for {COMPROMISED_USER} from {ATTACKER_IP} port {52100 + k} ssh2")
        )
    t_login = t0 + timedelta(minutes=19, seconds=12)
    auth_lines.append(
        (t_login, f"{t_login.strftime('%b %d %H:%M:%S')} {HOST} sshd[4412]: Accepted password for {COMPROMISED_USER} from {ATTACKER_IP} port 52110 ssh2 req_id=inc-101")
    )

    # Stage 2: Execution & Discovery (skewed +2h 07m!)
    for dt, seq, msg in [
        (t0 + timedelta(minutes=21, seconds=5), 9001, f'proc=bash user={COMPROMISED_USER} ip={ATTACKER_IP} action=EXEC cmd="whoami && id" req_id=inc-101'),
        (t0 + timedelta(minutes=22, seconds=40), 9002, f'proc=powershell user={COMPROMISED_USER} ip={ATTACKER_IP} action=EXEC cmd="powershell -EncodedCommand SQBFAFgA..."'),
        (t0 + timedelta(minutes=24, seconds=10), 9003, f'proc=sudo user={COMPROMISED_USER} action=EXEC cmd="sudo -l" privilege escalated to root'),
        (t0 + timedelta(minutes=29, seconds=30), 9004, 'proc=tar user=root action=EXEC cmd="tar -czf /tmp/vault.tar.gz /srv/finance/q4_payroll.xlsx /srv/secrets/db.env"'),
        # Sequence jump: 9004 -> 9019 (14 missing records!)
        (t0 + timedelta(minutes=34, seconds=0), 9019, 'proc=wevtutil user=root action=CLEAR cmd="wevtutil cl Security" log cleared'),
    ]:
        skew_ts = (dt + timedelta(hours=2, minutes=7)).strftime("%Y-%m-%dT%H:%M:%S")
        sev = "CRITICAL" if "wevtutil" in msg else "ERROR" if "Encoded" in msg else "WARN"
        proc_lines.append((dt, f"{skew_ts} {sev} [{HOST}] seq={seq} {msg}"))

    # Stage 3: Sensitive File Collection (JSONL)
    for dt, action, fpath, b in [
        (t0 + timedelta(minutes=26, seconds=15), "READ", "/srv/finance/q4_payroll.xlsx", 18_400_000),
        (t0 + timedelta(minutes=27, seconds=45), "READ", "/srv/secrets/db.env", 4_200),
        (t0 + timedelta(minutes=29, seconds=35), "WRITE", "/tmp/vault.tar.gz", 50_980_000),
        (t0 + timedelta(minutes=33, seconds=10), "DELETE", "/tmp/vault.tar.gz", 0),
    ]:
        file_lines.append(
            (
                dt,
                json.dumps(
                    {
                        "ts": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "host": HOST,
                        "user": "root" if action != "READ" else COMPROMISED_USER,
                        "ip": ATTACKER_IP,
                        "level": "WARN" if action == "READ" else "ERROR",
                        "action": action,
                        "file": fpath,
                        "bytes": b,
                    }
                ),
            )
        )

    # Stage 4: Exfiltration in network.log (+05:30 IST!)
    t_exfil = t0 + timedelta(minutes=31, seconds=20)
    ist_exfil = (t_exfil + timedelta(hours=5, minutes=30)).strftime("%Y-%m-%dT%H:%M:%S+05:30")
    net_lines.append(
        (t_exfil, f"{ist_exfil} ERROR [{HOST}] src=10.0.1.50 dst={ATTACKER_IP} dpt=8443 proto=TCP action=OUTBOUND bytes=50980000 user=root")
    )

    # Stage 5: Windows System Event log tamper alert (Event ID 1102 — Security audit log cleared!)
    t_tamper = t0 + timedelta(minutes=34, seconds=12)
    sys_lines.append(
        (t_tamper, f"Critical\t{t_tamper.strftime('%d-%m-%Y %H:%M:%S')}\tMicrosoft-Windows-Eventlog\t1102\tLog clear\tThe audit log was cleared by user {HOST}\\root ip={ATTACKER_IP}.")
    )
    t_app_err = t0 + timedelta(minutes=31, seconds=25)
    ap_err_ts = (t_app_err + timedelta(hours=5, minutes=30)).strftime("%d/%b/%Y:%H:%M:%S +0530")
    app_lines.append(
        (t_app_err, f'{ATTACKER_IP} - root [{ap_err_ts}] "POST /api/export?file=vault.tar.gz HTTP/1.1" 200 50980000')
    )

    # Intentional 18-minute silent logging GAP in auth.log (t0+35m .. t0+53m)
    gap_start = t0 + timedelta(minutes=35)
    gap_end = t0 + timedelta(minutes=53)
    auth_lines = [(dt, line) for dt, line in auth_lines if not (gap_start <= dt <= gap_end)]

    def _write_sorted(path: Path, items: list[tuple[datetime, str]], header: str = "") -> Path:
        items.sort(key=lambda pair: pair[0])
        text = ((header + "\n") if header else "") + "\n".join(line for _, line in items) + "\n"
        path.write_text(text, encoding="utf-8")
        return path

    return [
        _write_sorted(base_dir / "auth.log", auth_lines),
        _write_sorted(base_dir / "process.log", proc_lines),
        _write_sorted(base_dir / "files.jsonl", file_lines),
        _write_sorted(base_dir / "network.log", net_lines),
        _write_sorted(
            base_dir / "windows_system.txt",
            sys_lines,
            header="Level\tDate and Time\tSource\tEvent ID\tTask Category\tMessage",
        ),
        _write_sorted(base_dir / "app_web.log", app_lines),
    ]


if __name__ == "__main__":
    created = generate_incident_dataset()
    for p in created:
        print(f"Generated {p} ({p.stat().st_size / 1024:.1f} KB)")
