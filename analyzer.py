import argparse
import json
import re
from collections import defaultdict

# Regex pattern to extract timestamp, status (Failed/Successful), username, and IP address
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2})\s+"
    r"\w+\s+(?P<status>Failed|Successful)\s+login\s+for\s+user\s+"
    r"(?P<user>\w+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})$"
)


def parse_logs(file_path: str, threshold: int = 3) -> dict:
    """
    Reads a log file line-by-line, counts failed login attempts per IP,
    and flags IPs exceeding the failure threshold.
    """
    failed_attempts = defaultdict(int)
    targeted_users = defaultdict(set)
    total_lines = 0
    malformed_lines = 0
    successful_logins = 0

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            total_lines += 1
            match = LOG_PATTERN.match(line.strip())

            if not match:
                malformed_lines += 1
                continue

            status = match.group("status")
            user = match.group("user")
            ip = match.group("ip")

            if status == "Failed":
                failed_attempts[ip] += 1
                targeted_users[ip].add(user)
            elif status == "Successful":
                successful_logins += 1

    # Flag suspicious IPs where failed attempts >= threshold
    suspicious_ips = []
    for ip, count in failed_attempts.items():
        if count >= threshold:
            suspicious_ips.append({
                "ip_address": ip,
                "failed_attempts": count,
                "targeted_users": sorted(list(targeted_users[ip])),
                "severity": "HIGH" if count >= threshold * 2 else "MEDIUM"
            })

    # Sort suspicious IPs by highest failed attempts first
    suspicious_ips.sort(key=lambda item: item["failed_attempts"], reverse=True)

    return {
        "summary": {
            "total_logs_processed": total_lines,
            "malformed_logs": malformed_lines,
            "successful_logins": successful_logins,
            "total_failed_logins": sum(failed_attempts.values()),
            "suspicious_ip_count": len(suspicious_ips)
        },
        "alerts": suspicious_ips
    }


def main():
    parser = argparse.ArgumentParser(description="Security Log File Analyzer")
    parser.add_argument("logfile", help="Path to the log file to analyze")
    parser.add_argument(
        "-t", "--threshold", type=int, default=3,
        help="Failed login threshold to flag an IP (default: 3)"
    )
    parser.add_argument(
        "-o", "--output", default="security_report.json",
        help="Output JSON report file path"
    )

    args = parser.parse_args()
    report = parse_logs(args.logfile, args.threshold)

    # Print summary to console
    print("\n--- SECURITY ANALYSIS SUMMARY ---")
    for key, value in report["summary"].items():
        print(f"{key.replace('_', ' ').title()}: {value}")

    print("\n--- FLAGGED SUSPICIOUS IPs ---")
    if not report["alerts"]:
        print("No suspicious activity detected.")
    else:
        for alert in report["alerts"]:
            print(
                f"[{alert['severity']}] IP: {alert['ip_address']} | "
                f"Failed Attempts: {alert['failed_attempts']} | "
                f"Targeted Users: {', '.join(alert['targeted_users'])}"
            )

    # Save full report to JSON
    with open(args.output, "w", encoding="utf-8") as out_file:
        json.dump(report, out_file, indent=4)
    print(f"\nDetailed report saved to {args.output}")


if __name__ == "__main__":
    main()
    