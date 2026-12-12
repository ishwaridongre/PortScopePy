"""
PortScopePy
Python-based TCP port scanning and service analysis tool.

Use only on systems and networks you own or have explicit permission to test.
The scanner currently resolves targets to IPv4 addresses.
"""


import socket
import csv
import json
import time
import ssl
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed


# ==============================
# CONFIGURATION
# ==============================

MAX_WORKERS = 50
TIMEOUT = 2.5
BANNER_TIMEOUT = 0.7
MAX_PORTS_WITHOUT_CONFIRMATION = 1000

HTTP_PORTS = {80, 8000, 8080, 8888, 3000, 5000}
HTTPS_PORTS = {443, 8443}

services = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MS RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP",
    8080: "HTTP Proxy",
    8443: "HTTPS",
    27017: "MongoDB"
}


# ==============================
# INPUT VALIDATION
# ==============================

def get_target():

    while True:
        target = input("Enter target IP address or hostname: ").strip()

        if not target:
            print("Error: Target cannot be empty.\n")
            continue

        try:
            target_ip = socket.gethostbyname(target)
            print(f"\nTarget resolved successfully: {target_ip}")
            return target_ip

        except socket.gaierror:
            print("Error: Invalid hostname or IP address.\n")


def get_valid_port(message):

    while True:
        try:
            port = int(input(message))

            if 1 <= port <= 65535:
                return port

            print("Error: Port must be between 1 and 65535.")

        except ValueError:
            print("Error: Enter a valid number.")


def get_port_range():

    while True:
        start_port = get_valid_port("Enter starting port: ")
        end_port = get_valid_port("Enter ending port: ")

        if end_port < start_port:
            print("Error: Ending port cannot be smaller than starting port.\n")
            continue

        total_ports = end_port - start_port + 1

        if total_ports > MAX_PORTS_WITHOUT_CONFIRMATION:

            print(f"\nYou are about to scan {total_ports} ports.")
            confirm = input("Continue? (yes/no): ").strip().lower()

            if confirm not in ("yes", "y"):
                print("Scan cancelled.")
                return None, None

        return start_port, end_port


# ==============================
# BANNER GRABBING
# ==============================

def grab_banner(connection, port, target_ip):

    connection.settimeout(BANNER_TIMEOUT)

    try:

        if port in HTTP_PORTS:

            request = (
                f"HEAD / HTTP/1.1\r\n"
                f"Host: {target_ip}\r\n"
                f"Connection: close\r\n\r\n"
            )

            connection.sendall(request.encode())

            response = connection.recv(1024).decode(
                "utf-8", errors="replace"
            )

            if response:
                return response.splitlines()[0][:200]

        elif port in HTTPS_PORTS:

            context = ssl.create_default_context()
            # Certificate verification is disabled for response probing only.
            # This does not validate the server certificate or establish trust.
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with context.wrap_socket(
                connection,
                server_hostname=target_ip
            ) as secure_connection:

                request = (
                    f"HEAD / HTTP/1.1\r\n"
                    f"Host: {target_ip}\r\n"
                    f"Connection: close\r\n\r\n"
                )

                secure_connection.sendall(request.encode())

                response = secure_connection.recv(1024).decode(
                    "utf-8", errors="replace"
                )

                if response:
                    return response.splitlines()[0][:200]

        else:

            response = connection.recv(1024).decode(
                "utf-8", errors="replace"
            )

            if response:
                return response.strip()[:200]

    except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
        pass

    return None


# ==============================
# PORT SCANNING
# ==============================

def scan_port(target_ip, port):

    result = {
        "port": port,
        "status": None,
        "service": services.get(port, "Unknown"),
        "banner": None,
        "error_type": None,
        "error_message": None
    }

    try:

        with socket.create_connection(
            (target_ip, port),
            timeout=TIMEOUT
        ) as connection:

            result["status"] = "open"

            if port in HTTP_PORTS:
                result["service"] = "HTTP"
            elif port in HTTPS_PORTS:
                result["service"] = "HTTPS"

            result["banner"] = grab_banner(
                connection, port, target_ip
            )

            if result["banner"] and result["banner"].startswith("HTTP/"):
                result["service"] = "HTTP (response detected)"

    except ConnectionRefusedError as error:

        result["status"] = "closed"
        result["error_type"] = type(error).__name__
        result["error_message"] = str(error)

    except (socket.timeout, TimeoutError) as error:

        result["status"] = "timed_out"
        result["error_type"] = type(error).__name__
        result["error_message"] = str(error)

    except PermissionError as error:

        result["status"] = "permission_denied"
        result["error_type"] = type(error).__name__
        result["error_message"] = str(error)

    except OSError as error:

        result["status"] = "error"
        result["error_type"] = type(error).__name__
        result["error_message"] = str(error)

    return result


# ==============================
# CSV REPORT
# ==============================

def generate_csv_report(report_data, filename):

    fields = [
        "port",
        "status",
        "service",
        "banner",
        "error_type",
        "error_message"
    ]

    with open(filename, "w", newline="", encoding="utf-8") as file:

        writer = csv.DictWriter(file, fieldnames=fields)

        writer.writeheader()
        writer.writerows(report_data)


# ==============================
# JSON REPORT
# ==============================

def generate_json_report(
    report_data,
    filename,
    target_ip,
    start_port,
    end_port,
    counts,
    duration
):

    report = {
        "scan_information": {
            "target": target_ip,
            "start_port": start_port,
            "end_port": end_port,
            "total_ports_scanned": len(report_data),
            "scan_date": datetime.now().isoformat(),
            "scan_duration_seconds": round(duration, 3)
        },

        "summary": counts,

        "results": report_data
    }

    with open(filename, "w", encoding="utf-8") as file:

        json.dump(report, file, indent=4)


# ==============================
# REPORT PREFERENCES
# ==============================

def get_report_preferences():

    print("\n" + "=" * 55)
    print("              REPORT GENERATION")
    print("=" * 55)

    print("1. CSV only")
    print("2. JSON only")
    print("3. Both CSV and JSON")
    print("4. Skip report generation")

    while True:

        choice = input("\nChoose report format (1-4): ").strip()

        if choice in ("1", "2", "3", "4"):
            break

        print("Invalid choice. Please enter 1, 2, 3 or 4.")

    if choice == "4":
        return None, None

    default_folder = Path(__file__).resolve().parent / "reports"

    print("\nDefault report folder:")
    print(default_folder)

    folder_input = input(
        "\nEnter destination folder or press Enter for default: "
    ).strip()

    if folder_input:
        report_folder = Path(folder_input).expanduser()

    else:
        report_folder = default_folder

    try:
        report_folder.mkdir(parents=True, exist_ok=True)

    except OSError as error:
        print(f"\nUnable to create destination folder: {error}")
        print("Reports will be skipped.")
        return None, None

    return choice, report_folder


# ==============================
# MAIN PROGRAM
# ==============================

def main():

    print("=" * 55)
    print("                    PORTSCOPEPY")
    print("=" * 55)

    target_ip = get_target()

    start_port, end_port = get_port_range()

    if start_port is None:
        return

    total_ports = end_port - start_port + 1

    print("\n" + "=" * 55)
    print("SCAN CONFIGURATION")
    print("=" * 55)

    print(f"Target IP:       {target_ip}")
    print(f"Port range:      {start_port}-{end_port}")
    print(f"Total ports:     {total_ports}")
    print(f"Worker threads:  {MAX_WORKERS}")

    print("\nScanning started...\n")

    scan_start = time.perf_counter()

    report_data = []

    counts = {
        "open": 0,
        "closed": 0,
        "timed_out": 0,
        "permission_denied": 0,
        "error": 0
    }

    # Multithreaded scanning

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:

        future_to_port = {
            executor.submit(scan_port, target_ip, port): port
            for port in range(start_port, end_port + 1)
        }

        for future in as_completed(future_to_port):

            port = future_to_port[future]

            try:
                result = future.result()

            except Exception as error:

                result = {
                    "port": port,
                    "status": "error",
                    "service": services.get(port, "Unknown"),
                    "banner": None,
                    "error_type": type(error).__name__,
                    "error_message": str(error)
                }

            report_data.append(result)

            status = result["status"]

            if status in counts:
                counts[status] += 1
            else:
                counts["error"] += 1

    scan_end = time.perf_counter()

    duration = scan_end - scan_start

    # Sort results by port number

    report_data.sort(key=lambda item: item["port"])

    open_ports = [
        result for result in report_data
        if result["status"] == "open"
    ]

    # ==============================
    # SCAN SUMMARY
    # ==============================

    print("\n" + "=" * 55)
    print("                 SCAN SUMMARY")
    print("=" * 55)

    print(f"Target:              {target_ip}")
    print(f"Total ports scanned: {len(report_data)}")

    print(f"\nOpen ports:          {counts['open']}")
    print(f"Closed ports:        {counts['closed']}")
    print(f"Timed out:           {counts['timed_out']}")
    print(f"Permission denied:   {counts['permission_denied']}")
    print(f"Other errors:        {counts['error']}")

    accounted_ports = sum(counts.values())

    print(f"\nAccounted ports:     {accounted_ports}")
    print(f"Scan duration:       {duration:.2f} seconds")

    # ==============================
    # OPEN PORT DETAILS
    # ==============================

    print("\n" + "=" * 55)
    print("                OPEN PORT DETAILS")
    print("=" * 55)

    if open_ports:

        for result in open_ports:

            print(f"\nPort: {result['port']}")
            print("Status: OPEN")
            print(f"Service: {result['service']}")

            if result["banner"]:
                print(f"Banner: {result['banner']}")
            else:
                print("Banner: Not available")

    else:
        print("\nNo open ports found.")

    # ==============================
    # REPORT GENERATION
    # ==============================

    choice, report_folder = get_report_preferences()

    if choice is not None:

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

        try:

            if choice in ("1", "3"):

                csv_filename = report_folder / f"scan_report_{timestamp}.csv"

                generate_csv_report(report_data, csv_filename)

                print(f"\nCSV report saved: {csv_filename}")

            if choice in ("2", "3"):

                json_filename = report_folder / f"scan_report_{timestamp}.json"

                generate_json_report(
                    report_data,
                    json_filename,
                    target_ip,
                    start_port,
                    end_port,
                    counts,
                    duration
                )

                print(f"\nJSON report saved: {json_filename}")

        except OSError as error:

            print(f"\nError generating report: {error}")

    else:

        print("\nReport generation skipped.")

    print("\n" + "=" * 55)
    print("Scanning completed!")
    print("=" * 55)


if __name__ == "__main__":
    main()
