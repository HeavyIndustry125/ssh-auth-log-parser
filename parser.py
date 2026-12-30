import argparse
import csv
import json
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List

# Matches standard syslog SSH failed password lines (with or without "invalid user")
FAILED_SSH_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user )?(?P<user>\S+)\s+"
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
)


def parse_timestamp(raw_ts: str, year: int) -> datetime:
    """Parse a syslog timestamp (e.g. 'Dec 29 08:15:10') into a datetime object."""
    return datetime.strptime(f"{year} {raw_ts}", "%Y %b %d %H:%M:%S")


def parse_auth_log(
    log_path: Path,
    threshold: int = 5,
    window_seconds: int = 60,
    year: int = 2026,
) -> Dict:
    """Parse an auth.log file and detect potential SSH brute-force attempts."""
    attempts_by_ip: Dict[str, List[Dict]] = defaultdict(list)

    with log_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            match = FAILED_SSH_PATTERN.search(line)
            if not match:
                continue

            ts = parse_timestamp(match.group("timestamp"), year)
            ip = match.group("ip")
            attempts_by_ip[ip].append(
                {
                    "timestamp": ts.isoformat(),
                    "dt": ts,
                    "user": match.group("user"),
                    "host": match.group("host"),
                    "port": int(match.group("port")),
                }
            )

    alerts = []
    summary = []

    for ip, events in sorted(attempts_by_ip.items()):
        events.sort(key=lambda e: e["dt"])
        unique_users = sorted({e["user"] for e in events})
        summary.append(
            {
                "ip": ip,
                "total_failures": len(events),
                "targeted_users": unique_users,
                "first_seen": events[0]["timestamp"],
                "last_seen": events[-1]["timestamp"],
            }
        )

        # Sliding window check for brute-force bursts
        left = 0
        flagged = False
        for right in range(len(events)):
            while (events[right]["dt"] - events[left]["dt"]).total_seconds() > window_seconds:
                left += 1
            count_in_window = right - left + 1
            if count_in_window >= threshold:
                alerts.append(
                    {
                        "ip": ip,
                        "severity": "HIGH",
                        "reason": f"{count_in_window} failed SSH logins within {window_seconds}s",
                        "targeted_users": unique_users,
                        "window_start": events[left]["timestamp"],
                        "window_end": events[right]["timestamp"],
                    }
                )
                flagged = True
                break

    return {
        "log_file": str(log_path),
        "total_failed_attempts": sum(len(v) for v in attempts_by_ip.values()),
        "unique_source_ips": len(attempts_by_ip),
        "alerts": alerts,
        "ip_summary": summary,
    }


def write_csv(report: Dict, output_path: Path) -> None:
    """Write IP summary data to a CSV file."""
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["ip", "total_failures", "targeted_users", "first_seen", "last_seen"],
        )
        writer.writeheader()
        for row in report["ip_summary"]:
            writer.writerow(
                {
                    **row,
                    "targeted_users": ";".join(row["targeted_users"]),
                }
            )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Parse Linux auth.log files and flag potential SSH brute-force attacks."
    )
    parser.add_argument("log_file", type=Path, help="Path to auth.log file")
    parser.add_argument("--threshold", type=int, default=5, help="Failed attempts to trigger alert (default: 5)")
    parser.add_argument("--window", type=int, default=60, help="Sliding window in seconds (default: 60)")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="Log year for timestamps")
    parser.add_argument("--json-out", type=Path, help="Optional path to save full JSON report")
    parser.add_argument("--csv-out", type=Path, help="Optional path to save IP summary CSV")
    args = parser.parse_args()

    if not args.log_file.exists():
        raise SystemExit(f"Error: log file not found: {args.log_file}")

    report = parse_auth_log(
        args.log_file,
        threshold=args.threshold,
        window_seconds=args.window,
        year=args.year,
    )

    print(f"Analyzed: {report['log_file']}")
    print(f"Total failed SSH attempts: {report['total_failed_attempts']}")
    print(f"Unique source IPs: {report['unique_source_ips']}")
    print("-" * 50)

    if report["alerts"]:
        print(f"ALERTS TRIGGERED ({len(report['alerts'])}):")
        for alert in report["alerts"]:
            print(f"  [{alert['severity']}] {alert['ip']} - {alert['reason']}")
            print(f"    Users: {', '.join(alert['targeted_users'])}")
            print(f"    Window: {alert['window_start']} -> {alert['window_end']}")
    else:
        print("No brute-force alerts triggered.")

    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nSaved JSON report to: {args.json_out}")

    if args.csv_out:
        write_csv(report, args.csv_out)
        print(f"Saved CSV summary to: {args.csv_out}")


if __name__ == "__main__":
    main()
