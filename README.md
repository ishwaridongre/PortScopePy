# 🔐 PortScopePy

### Python-Based TCP Port Scanning & Service Analysis Tool

PortScopePy is a multithreaded Python-based network reconnaissance tool designed to scan TCP ports, identify port states, detect commonly associated services, retrieve service banners and generate structured scan reports.

---

## 📌 Project Overview

PortScopePy is designed to examine a target host over a user-defined port range and provide information about the availability of its TCP ports.

Built using Python socket programming and multithreading, the tool performs concurrent TCP connection attempts to identify open, closed and unresponsive ports.

Beyond basic port scanning, PortScopePy incorporates service identification, banner grabbing, HTTP response detection and structured report generation through CSV and JSON formats.

The project demonstrates the practical application of network programming, concurrent execution, exception handling and data reporting in cybersecurity.

## ✨ Key Features

- **TCP Port Scanning:** Detects the availability of TCP ports using socket connections.
- **Multithreading:** Uses `ThreadPoolExecutor` to perform concurrent scanning.
- **Input Validation:** Validates target information and requested port ranges.
- **Target Resolution:** Resolves hostnames into IP addresses.
- **Service Identification:** Identifies commonly associated services using port mappings.
- **Banner Grabbing:** Attempts to retrieve additional information from detected services.
- **HTTP Response Detection:** Recognises HTTP responses from detected services.
- **Error Classification:** Differentiates between closed ports, timeouts, permission issues and other errors.
- **Scan Statistics:** Displays scan duration and a summary of detected port states.
- **Report Generation:** Exports scan results in CSV and JSON formats.
- **Custom Report Location:** Allows users to select where generated reports are saved.

## 🏗️ System Architecture

PortScopePy follows a structured scanning workflow in which user input is validated, scanning tasks are executed concurrently, and the resulting information is processed and exported.

```mermaid
flowchart TD
    A["User Input"] --> B["Input Validation"]
    B --> C["Target Resolution"]
    C --> D["Multithreaded Scanning Engine"]
    D --> E["TCP Connection Attempts"]
    E --> F["Port Status Classification"]
    F --> G["Service Identification"]
    G --> H["Banner Grabbing"]
    H --> I["Result Collection"]
    I --> J["Scan Summary"]
    J --> K{"Report Generation"}
    K -->|CSV| L["CSV Export"]
    K -->|JSON| M["JSON Export"]
    K -->|Both| N["CSV + JSON Export"]
    K -->|Skip| O["Finish"]
    L --> O
    M --> O
    N --> O
```

## ⚙️ How It Works

The scanning process follows these steps:

1. **Target Input:** The user enters a target IP address or hostname.
2. **Validation:** The scanner validates the target and requested port range.
3. **Target Resolution:** The hostname is resolved into an IP address when required.
4. **Concurrent Scanning:** The scanning engine distributes port-scanning tasks across multiple worker threads.
5. **TCP Connection:** The scanner attempts to establish a TCP connection with each requested port.
6. **Port Classification:** Based on the connection outcome, the port is classified.
7. **Service Identification:** Common service mappings are used to identify likely services.
8. **Banner Grabbing:** The scanner attempts to retrieve additional service information.
9. **Result Analysis:** Results are collected and scan statistics are calculated.
10. **Report Generation:** The user can export results as CSV, JSON, both formats or skip report generation.

### Port Status Classification

| Status            | Description                                        |
| ----------------- | -------------------------------------------------- |
| Open              | TCP connection successfully established            |
| Closed            | Connection was refused by the target               |
| Timed Out         | No response received within the configured timeout |
| Permission Denied | Scanning operation was blocked by permissions      |
| Error             | Another connection or scanning error occurred      |

**Understanding scan results:** A timeout is classified separately rather than being treated as a closed port. This distinction is important because firewalls, packet filtering and network conditions may prevent a response, making the actual port state inconclusive.

## 🧩 Project Structure

```text
PortScopePy/
│
├── port_scanner.py
├── README.md
├── .gitignore
│
└── screenshots/
    ├── scan_output.png
    ├── csv_report.png
    └── json_report.png
```

| File / Folder     | Purpose                             |
| ----------------- | ----------------------------------- |
| `port_scanner.py` | Main scanner implementation         |
| `README.md`       | Project documentation               |
| `.gitignore`      | Excludes unnecessary files          |
| `screenshots/`    | Stores project demonstration images |

## 📊 Results & Demonstration

PortScopePy was tested using a controlled local environment and different scanning and report-generation scenarios.

A local HTTP server was used to create a known open TCP port for testing. After verifying successful detection and HTTP response retrieval, the server was stopped to test closed-port detection.

Additional tests were conducted to verify report generation, custom report destinations and the option to skip report generation.

### Test Results

| Test Scenario                       | Expected Behaviour                 | Result     |
| ----------------------------------- | ---------------------------------- | ---------- |
| Scan an active local HTTP server    | Detect open port and HTTP response | Successful |
| Scan after stopping the HTTP server | Identify refused connection        | Successful |
| Generate CSV report                 | Save scan results in CSV format    | Successful |
| Generate JSON report                | Save scan results in JSON format   | Successful |
| Generate both reports               | Save both formats                  | Successful |
| Custom report directory             | Save reports to selected location  | Successful |
| Skip report generation              | Finish without exporting reports   | Successful |

### Scanner Output

![PortScopePy Scanner Output](screenshots/scan_output.png)
![PortScopePy Additional Scanner Output](screenshots/scan_output1.png)

### CSV Report

![PortScopePy CSV Report](screenshots/csv_report.png)

### JSON Report

![PortScopePy JSON Report](screenshots/json_report.png)

### 🎥 Project Demo

**Video demonstration:** To be added.

The demonstration will cover target input, TCP port scanning, HTTP banner detection and report generation.

## 🛠️ Technologies Used

| Technology         | Application                   |
| ------------------ | ----------------------------- |
| Python             | Core programming language     |
| Socket             | TCP connection handling       |
| ThreadPoolExecutor | Concurrent scanning           |
| CSV                | Structured report export      |
| JSON               | Structured data storage       |
| SSL                | TLS connection handling       |
| Pathlib            | File and directory management |

## 🚀 Installation & Usage

### Requirements

- Python 3 installed
- No external Python packages required

### 1. Clone the Repository

```bash
git clone https://github.com/your-username/PortScopePy.git
```

### 2. Navigate to the Project Directory

```bash
cd PortScopePy
```

### 3. Run the Scanner

```bash
python port_scanner.py
```

### 4. Follow the On-Screen Instructions

Enter the target, specify the port range, and select your preferred report-generation option.

## 🧠 Challenges & Key Learnings

Developing PortScopePy provided practical experience with:

- Implementing TCP connections using Python socket programming.
- Understanding concurrent execution through multithreading.
- Handling different socket exceptions and classifying port states.
- Implementing banner grabbing and HTTP response detection.
- Managing scan results and exporting structured data.
- Debugging unexpected scanning behaviour and improving result classification.
- Organising a Python project for documentation and version control.

## ⚠️ Limitations

- Currently supports TCP scanning only; UDP scanning is not implemented.
- Service identification relies on common port mappings and available responses, so it does not guarantee exact service or version identification.
- Banner information may not be available for every open port.
- Firewalls and network filtering may prevent responses, resulting in timed-out or inconclusive scan results.
- Scan results reflect the network conditions and accessibility of the target at the time of scanning.

## 🔒 Ethical Use

PortScopePy is developed for educational purposes and authorised network testing.

Only scan systems and networks for which you have explicit permission. The author is not responsible for misuse of this tool.

## 👩‍💻 Author

**ISHWARI DONGRE**

Cybersecurity Enthusiast | Engineering Student

GitHub:[ishwaridongre](https://github.com/your-username)

---

⭐ If you find this project useful, consider giving the repository a star!
