
import re
from datetime import datetime

import pandas as pd


LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"(?P<severity>INFO|WARNING|ERROR|CRITICAL) "
    r"(?P<service>[A-Za-z0-9_.-]+) "
    r"(?P<message>.+)$"
)


class LogFormatError(ValueError):
    pass


def parse_log_text(log_text):

    records = []
    invalid_lines = []

    if not log_text.strip():
        raise LogFormatError("Log content is empty.")

    for line_number, line in enumerate(log_text.splitlines(), start=1):

        line = line.strip()

        # Ignore blank lines
        if not line:
            continue

        match = LOG_PATTERN.fullmatch(line)

        if not match:
            invalid_lines.append(line_number)
            continue

        record = match.groupdict()

        # Validate actual date and time
        try:
            datetime.strptime(
                record["timestamp"],
                "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            invalid_lines.append(line_number)
            continue

        records.append(record)

    # Reject empty files or files without valid logs
    if not records:
        raise LogFormatError(
            "No valid application log entries found. "
            "Expected format: YYYY-MM-DD HH:MM:SS "
            "LEVEL SERVICE MESSAGE"
        )

    # Reject files containing malformed entries
    if invalid_lines:
        line_numbers = ", ".join(map(str, invalid_lines[:10]))

        raise LogFormatError(
            f"Invalid log format found on line(s): {line_numbers}. "
            "Please upload a valid application log file."
        )

    df = pd.DataFrame(records)

    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        format="%Y-%m-%d %H:%M:%S",
        errors="raise"
    )

    return df


def preprocess_logs(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return parse_log_text(file.read())


if __name__ == "__main__":

    logs = preprocess_logs(
        "backend/datasets/sample_logs.txt"
    )

    print("\nProcessed Logs:\n")
    print(logs.to_string(index=False))

    print("\nSeverity Distribution:\n")
    print(logs["severity"].value_counts())
