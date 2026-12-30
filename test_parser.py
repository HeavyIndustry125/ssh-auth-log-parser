from pathlib import Path
from parser import parse_auth_log


def test_detects_brute_force_ip():
    report = parse_auth_log(Path("sample_auth.log"), threshold=5, window_seconds=60, year=2026)

    assert report["total_failed_attempts"] == 7
    assert report["unique_source_ips"] == 2
    assert len(report["alerts"]) == 1
    assert report["alerts"][0]["ip"] == "203.0.113.45"
    assert report["alerts"][0]["severity"] == "HIGH"


def test_higher_threshold_triggers_no_alerts():
    report = parse_auth_log(Path("sample_auth.log"), threshold=10, window_seconds=60, year=2026)

    assert report["alerts"] == []
