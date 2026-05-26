import difflib
import hashlib
import json
import os
import time
from datetime import datetime

WATCH_FOLDER = "monitored"
REPORT_FOLDER = "reports"
BASELINE_FILE = "baseline.json"
ALERT_FILE = os.path.join(REPORT_FOLDER, "alerts.txt")
SCAN_INTERVAL = 3
TEXT_EXTENSIONS = [".txt", ".log", ".csv", ".md", ".json"]


def ensure_folders_exist():
    os.makedirs(WATCH_FOLDER, exist_ok=True)
    os.makedirs(REPORT_FOLDER, exist_ok=True)


def calculate_hash(filepath):
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def read_text_file(filepath):
    try:
        with open(filepath, "r", encoding="utf-8") as file:
            return file.readlines()
    except UnicodeDecodeError:
        return []


def is_text_file(filename):
    return os.path.splitext(filename)[1].lower() in TEXT_EXTENSIONS


def scan_files():
    files = {}

    for filename in os.listdir(WATCH_FOLDER):
        filepath = os.path.join(WATCH_FOLDER, filename)

        if os.path.isfile(filepath):
            files[filename] = {
                "hash": calculate_hash(filepath),
                "modified_time": os.path.getmtime(filepath),
                "content": read_text_file(filepath) if is_text_file(filename) else []
            }

    return files


def create_baseline():
    baseline = scan_files()

    with open(BASELINE_FILE, "w", encoding="utf-8") as file:
        json.dump(baseline, file, indent=4)

    print("[+] Baseline created")


def load_baseline():
    with open(BASELINE_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def log_alert(alert):
    with open(ALERT_FILE, "a", encoding="utf-8") as file:
        file.write(alert + "\n\n")


def create_alert(severity, message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alert = f"[{timestamp}] [{severity}] {message}"

    print(alert)
    log_alert(alert)


def create_diff(old_content, new_content):
    diff = difflib.unified_diff(
        old_content,
        new_content,
        fromfile="OLD",
        tofile="NEW",
        lineterm=""
    )

    return "\n".join(diff)


def format_modified_time(timestamp):
    return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")


def monitor():
    baseline = load_baseline()

    print("=== File Integrity Monitor ===")
    print(f"[SOC] Watching folder: {WATCH_FOLDER}")
    print(f"[SOC] Alerts saved to: {ALERT_FILE}")
    print("[SOC] Monitoring started...\n")

    while True:
        current_files = scan_files()

        for filename, current_data in current_files.items():
            if filename not in baseline:
                create_alert(
                    "HIGH",
                    f"New file created -> {filename}\n"
                    f"SHA256: {current_data['hash']}\n"
                    f"Modified Time: {format_modified_time(current_data['modified_time'])}"
                )

            elif current_data["hash"] != baseline[filename]["hash"]:
                old_data = baseline[filename]

                message = (
                    f"File modified -> {filename}\n"
                    f"OLD HASH: {old_data['hash']}\n"
                    f"NEW HASH: {current_data['hash']}\n"
                    f"Modified Time: {format_modified_time(current_data['modified_time'])}"
                )

                if is_text_file(filename):
                    diff_output = create_diff(
                        old_data.get("content", []),
                        current_data.get("content", [])
                    )

                    if diff_output:
                        message += f"\n\nChanges Detected:\n{diff_output}"

                create_alert("CRITICAL", message)

        for filename in baseline:
            if filename not in current_files:
                create_alert(
                    "MEDIUM",
                    f"File deleted -> {filename}"
                )

        baseline = current_files.copy()
        time.sleep(SCAN_INTERVAL)


def main():
    ensure_folders_exist()

    if not os.path.exists(BASELINE_FILE):
        create_baseline()

    monitor()


if __name__ == "__main__":
    main()