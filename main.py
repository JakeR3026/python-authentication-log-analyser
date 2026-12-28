
from collections import defaultdict
from datetime import datetime, timedelta
BRUTE_FORCE_THRESHOLD = 3
TIME_WINDOW_MINUTES = 5

def parse_log_line(line):
    """Validate and parse one authentication log entry."""

    parts = line.split()

    if len(parts) != 5:
        return None

    try:
        timestamp = datetime.strptime(
            parts[0] + " " + parts[1],
            "%Y-%m-%d %H:%M:%S"
        )
    except ValueError:
        return None

    ip = parts[2]
    status = parts[3]
    username = parts[4]

    if status not in ["FAILED", "SUCCESS"]:
        return None

    return {
        "timestamp": timestamp,
        "ip": ip,
        "status": status,
        "username": username
    }


def load_log_file(filename):
    """Read and parse the authentication log."""

    events = []
    invalid_lines = 0

    with open(filename, "r") as log_file:

        for line in log_file:
            event = parse_log_line(line)

            if event is None:
                invalid_lines += 1
            else:
                events.append(event)

    return events, invalid_lines


def analyse_events(events):
    """Identify suspicious authentication behaviour."""

    failed_attempts = defaultdict(int)
    failed_events = defaultdict(list)
    successful_attempts = defaultdict(int)

    usernames_by_ip = defaultdict(set)
    privileged_failures = defaultdict(int)

    successful_after_failures = defaultdict(int)
    last_failed_time = {}

    privileged_accounts = {"admin", "root"}

    # Process events in chronological order.
    events.sort(key=lambda event: event["timestamp"])

    for event in events:

        ip = event["ip"]
        username = event["username"]
        timestamp = event["timestamp"]
        status = event["status"]

        if status == "FAILED":

            failed_attempts[ip] += 1
            failed_events[ip].append(timestamp)

            usernames_by_ip[ip].add(username)

            last_failed_time[ip] = timestamp

            if username.lower() in privileged_accounts:
                privileged_failures[ip] += 1

        elif status == "SUCCESS":

            successful_attempts[ip] += 1

            if ip in last_failed_time:
                successful_after_failures[ip] += 1

    # Detect repeated failures within five minutes.
    brute_force_ips = []

    for ip, timestamps in failed_events.items():

        timestamps.sort()
        window_start = 0

        for window_end in range(len(timestamps)):

            while (
                timestamps[window_end] - timestamps[window_start]
                > timedelta(minutes=TIME_WINDOW_MINUTES)
            ):
                window_start += 1

            attempts = window_end - window_start + 1

            if attempts >= BRUTE_FORCE_THRESHOLD:
                brute_force_ips.append(ip)
                break

    # Identify account enumeration.
    enumeration_ips = [
        ip for ip, usernames in usernames_by_ip.items()
        if len(usernames) >= 3
    ]

    # Identify privileged account targeting.
    privileged_ips = [
        ip for ip, attempts in privileged_failures.items()
        if attempts >= 2
    ]

    return {
        "total_events": len(events),
        "failed_attempts": dict(failed_attempts),
        "successful_attempts": dict(successful_attempts),
        "brute_force_ips": brute_force_ips,
        "enumeration_ips": enumeration_ips,
        "privileged_ips": privileged_ips,
        "successful_after_failures": dict(successful_after_failures)
    }


def generate_report(report, invalid_lines):
    """Display the security analysis report."""

    print("\n========== SECURITY REPORT ==========")

    print(f"Valid events: {report['total_events']}")
    print(f"Invalid entries: {invalid_lines}")

    print("\nBRUTE-FORCE DETECTION")

    for ip in report["brute_force_ips"]:
        print(f"High: {ip} - Repeated failed logins")

    print("\nACCOUNT ENUMERATION")

    for ip in report["enumeration_ips"]:
        print(f"WARNING: {ip} attempted multiple usernames")

    print("\nPRIVILEGED ACCOUNT TARGETING")

    for ip in report["privileged_ips"]:
        print(f"WARNING: {ip} repeatedly targeted privileged accounts")

    print("\nSUCCESSFUL LOGIN AFTER FAILURES")

    for ip, attempts in report["successful_after_failures"].items():
        if attempts > 0:
            print(
                f"INVESTIGATE: {ip} - "
                f"{attempts} successful login(s) after failures"
            )

    print("\n=====================================")


def main():
    """Run the authentication log analyser."""

    print("================================")
    print("     AUTHENTICATION ANALYSER")
    print("================================")

    try:
        events, invalid_lines = load_log_file("auth.log")

        report = analyse_events(events)

        alerts = generate_alerts(report)
        save_alerts(alerts)
        print("\nSECURITY ALERTS")
        print("================")

        for alert in alerts:
            print(f"Severity: {alert['severity']}")
            print(f"Type: {alert['type']}")
            print(f"IP Address: {alert['ip']}")
            print("----------------")

        generate_report(report, invalid_lines)

    except FileNotFoundError:
        print("ERROR: auth.log could not be found.")

    except PermissionError:
        print("ERROR: Permission denied when reading auth.log.")

def generate_alerts(report):
    """Generate alerts based on the analysis report."""

    alerts = []

    for ip in report["brute_force_ips"]:
        alerts.append({
            "severity": "HIGH",
            "type": "Brute Force",
            "ip": ip
            
        })
    for ip in report["enumeration_ips"]:
        alerts.append({
            "severity": "MEDIUM",
            "type": "Account Enumeration",
            "ip": ip
        })

    return alerts

def save_alerts(alerts, filename="security_alerts.txt"):

    with open(filename, "w") as file:

        file.write("SECURITY ALERT REPORT\n")
        file.write("=====================\n\n")

        for alert in alerts:

            file.write(f"Severity: {alert['severity']}\n")
            file.write(f"Type: {alert['type']}\n")
            file.write(f"IP Address: {alert['ip']}\n")
            file.write("---------------------\n")

    print(f"\nSecurity alerts saved to {filename}")

if __name__ == "__main__":
    main()
