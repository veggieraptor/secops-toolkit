import argparse
import re
from collections import Counter
from datetime import datetime, timedelta
from ipaddress import ip_address

__version__ = "0.1.0"

DEFAULT_THRESHOLD = 5
DEFAULT_FORMAT = "summary"
BLACKLIST_THRESHOLD = 10  # minutes
FAILED_KEYWORD = "failed"

TIMESTAMP_PATTERN = r"\d{4}-\d{1,2}-\d{1,2}T\d{1,2}:\d{1,2}:\d{2}\.\d{6}"
IP_PATTERN = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
USER_PATTERN = r"for (?:invalid user )?(\S+) from"


class Event:
    def __init__(self, timestamp, source_ip, username_attempted):
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.username_attempted = username_attempted


def failed_auth_extract(
    logfile, threshold=DEFAULT_THRESHOLD, minutes_threshold=None, format=DEFAULT_FORMAT
):

    if minutes_threshold is None:
        cutoff = None
        since_string = ""
    else:
        cutoff = datetime.now() - timedelta(minutes=minutes_threshold)
        since_string = f"SINCE {cutoff}"

    with open(logfile, "r") as file:
        logfile_lines = file.read().splitlines()

    logfile_failed_lines = [l for l in logfile_lines if FAILED_KEYWORD in l.lower()]

    failure_events = []
    for log_line in logfile_failed_lines:
        timestamps_found = re.findall(TIMESTAMP_PATTERN, log_line)
        timestamp = (
            datetime.fromisoformat(timestamps_found[0])
            if timestamps_found
            else datetime.max  # None
        )

        if cutoff is None or timestamp >= cutoff:
            pseudo_ips_found = re.findall(IP_PATTERN, log_line)
            ips_found = [addr for addr in pseudo_ips_found if is_valid_ipv4(addr)]
            source_ip = "" if not ips_found else ips_found[0]

            username_attempted_found = re.findall(USER_PATTERN, log_line)
            username_attempted = (
                "" if not username_attempted_found else username_attempted_found[0]
            )

            event = Event(timestamp, source_ip, username_attempted)
            failure_events.append(event)

    if format == "summary":
        print_summary(
            logfile, len(logfile_lines), failure_events, threshold, since_string
        )
    elif format == "simple_list":
        print_simple_list(failure_events)
    elif format == "blacklist":
        print_blacklist(failure_events, threshold)


def print_summary(logfile, num_logfile_lines, failure_events, threshold, since_string):
    num_tot_fails = len(failure_events)

    source_ip_failed_counter = Counter(event.source_ip for event in failure_events)
    num_ip_failed = len({ev.source_ip for ev in failure_events})

    user_failed_counter = Counter(event.username_attempted for event in failure_events)

    # grouped: ip > users > timestamp
    grouped_events_by_ip_and_users = {}
    for ev in failure_events:
        if ev.source_ip not in grouped_events_by_ip_and_users:
            grouped_events_by_ip_and_users[ev.source_ip] = {}
        if ev.username_attempted not in grouped_events_by_ip_and_users[ev.source_ip]:
            grouped_events_by_ip_and_users[ev.source_ip][ev.username_attempted] = []
        grouped_events_by_ip_and_users[ev.source_ip][ev.username_attempted].append(
            ev.timestamp
        )

    SEP = "=" * 82
    SUB = "-" * 82

    print(SEP)
    print(f"FAILED AUTHENTICATION ATTEMPTS SUMMARY {since_string}")
    print(SEP)
    print(f"Analyzed file   : {logfile}")
    print(f"Total lines     : {num_logfile_lines}")
    print(f"Failed attempts : {num_tot_fails}")
    print(f"Unique source IPs: {num_ip_failed}")
    print(f"Alert threshold : >= {threshold} attempts")

    print("\n" + SUB)
    print("TOP SOURCE IPs")
    print(SUB)
    for source_ip, cnt in source_ip_failed_counter.most_common():
        marker = "!!" if cnt >= threshold else "  "
        flag = f"[ALERT >= {threshold}]" if cnt >= threshold else "[OK]"
        print(f"{marker} {source_ip:<18} {cnt:>6} attempts  {flag}")

    print("\n" + SUB)
    print("TOP TARGET USERNAMES")
    print(SUB)
    for user, cnt in user_failed_counter.most_common():
        print(f"   {user:<15} {cnt:>6} attempts")

    print("\n" + SUB)
    print("TIMELINE DETAIL BY IP")
    print(SUB)
    for source_ip, cnt in source_ip_failed_counter.most_common():
        general_flag = f"[ALERT >= {threshold}]" if cnt >= threshold else "[OK]"
        print(f"{source_ip}  ({cnt} attempts) {general_flag}")
        for user, tms in grouped_events_by_ip_and_users[source_ip].items():
            num_attempts_per_user = len(tms)
            print(
                f"   {user:<15} {num_attempts_per_user:>4}x  {min(tms)} -> {max(tms)}"
            )


def print_simple_list(failure_events):
    for event in failure_events:
        print(f"{event.timestamp} {event.source_ip} {event.username_attempted}")


def print_blacklist(failure_events, threshold=5, window_minutes=10):
    print(f"IP BLACKLIST (threshold={threshold}, window_minutes={window_minutes})")

    timestamps_by_ip = {}
    for ev in failure_events:
        if ev.source_ip not in timestamps_by_ip:
            timestamps_by_ip[ev.source_ip] = []
        timestamps_by_ip[ev.source_ip].append(ev.timestamp)

    window = timedelta(minutes=window_minutes)
    blacklist = []
    for ip, timestamps in timestamps_by_ip.items():
        ts = sorted(timestamps)
        for i in range(len(ts) - threshold + 1):
            if ts[i + threshold - 1] - ts[i] <= window:
                # if I have N=threshold timestamps in the window
                blacklist.append(ip)
                break

    print("\n".join(blacklist))


def difference_in_minutes(t2, t1):
    return int((t2 - t1).total_seconds() // 60)


def is_valid_ipv4(text):
    try:
        ip_address(text)
        return True
    except ValueError:
        return False


def positive_int(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Must be an integer")

    if number <= 0:
        raise argparse.ArgumentTypeError("Must be greater than 0")

    return number


def main():
    parser = argparse.ArgumentParser(
        prog="ssh_brute_force_detector",
        description=(
            "Analyze an SSH authentication log and extract failed login attempts, "
            "including their timestamps, source IP addresses, and attempted usernames. "
            "Use --minutes to limit results to a recent time window. "
            "Use --format to choose format:\n"
            "\t summary: displays aggregated statistics and flag source IPs that meet the configured threshold;\n"
            "\t simple_list: displays a simple list of failed login attempts (timestamp, source ip, username attempted)\n"
            "\t blacklist: displays a list of IPs that have shown attack behaviour"
        ),
        epilog=(
            "Examples:\n"
            "  %(prog)s data/sample/sample_auth.log\n"
            "      Show a summary of failed attempts in the log.\n"
            "  %(prog)s data/sample/sample_auth.log --minutes 5 --format simple_list\n"
            "      List failed attempts from the last 5 minutes.\n"
            "  %(prog)s data/sample/sample_auth.log --minutes 60 --threshold 10\n"
            "      Show a summary for the last 60 minutes and flag IPs with at least 10 attempts."
        ),
    )
    parser.add_argument(
        "logfile",
        help="Path to the log file to analyze.",
    )
    parser.add_argument(
        "-t",
        "--threshold",
        type=positive_int,
        default=DEFAULT_THRESHOLD,
        metavar="N",
        help="Minimum number of failed attempts per source IP to flag it as suspicious (default: %(default)s).",
    )
    parser.add_argument(
        "-m",
        "--minutes",
        type=positive_int,
        metavar="N",
        help="Extract failed SSH login attempts from the last N minutes; if omitted, extract all available logs.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["summary", "simple_list", "blacklist"],
        default=DEFAULT_FORMAT,
        help="Output format (default: %(default)s).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    args = parser.parse_args()

    failed_auth_extract(args.logfile, args.threshold, args.minutes, args.format)


if __name__ == "__main__":
    main()
