# Python Authentication Log Analyser

A Python-based security analysis tool that examines authentication logs, identifies suspicious login activity and generates security alerts.

## Project Overview

This project was developed to demonstrate practical Python programming and foundational cybersecurity concepts, with a focus on authentication monitoring and suspicious login detection.

The analyser processes authentication log files, identifies potentially malicious activity and produces structured security reports.

## Features

- Authentication log parsing
- Detection of repeated failed login attempts
- Brute-force activity detection
- Account enumeration detection
- Privileged account targeting detection
- Identification of successful logins following failed attempts
- Severity-based security alert generation
- Export of security alerts to a text file
- Automated testing using Python's `unittest` framework

## Detection Logic

The analyser currently uses the following detection rules:

| Detection | Description |
|---|---|
| Brute force | Detects repeated failed login attempts within a configured time window |
| Account enumeration | Identifies IP addresses attempting to authenticate against multiple usernames |
| Privileged account targeting | Identifies repeated attempts against privileged accounts |
| Successful login after failures | Flags successful authentication following previous failures from the same IP |

These detections are heuristic indicators of suspicious activity, not proof of malicious behaviour.

## Technologies Used

- Python 3
- Ubuntu Linux / WSL2
- Visual Studio Code
- Git
- GitHub
- Python `unittest`

## Project Structure

```text
python-authentication-log-analyser/
│
├── main.py
├── auth.log
├── .gitignore
├── README.md
│
└── tests/
    └── test_analyser.py
```

Generated security reports are saved as `security_alerts.txt`.

## Installation

Clone the repository:

```bash
git clone https://github.com/JakeR3026/python-authentication-log-analyser.git
```

Navigate into the project:

```bash
cd python-authentication-log-analyser
```

Run the analyser:

```bash
python3 main.py
```

## Running Automated Tests

Run the test suite:

```bash
python3 -m unittest discover -s tests -v
```

The current test suite contains 10 automated tests covering:

- Valid log entries
- Invalid log entries
- Brute-force detection
- Account enumeration
- Empty event handling
- Successful login following failures
- False-positive prevention for successful logins
- Alert generation
- Security report export

## Example Security Alerts

```text
SECURITY ALERT REPORT
=====================

Severity: HIGH
Type: Brute Force
IP Address: 203.0.113.25

Severity: MEDIUM
Type: Account Enumeration
IP Address: 203.0.113.90
```

## Learning Objectives

This project helped develop practical experience with:

- Python functions and data structures
- File handling and log parsing
- Conditional logic and iteration
- Datetime processing
- Security detection heuristics
- Exception handling
- Automated software testing
- Git version control

## Future Improvements

Planned improvements include:

- JSON security report exports
- Improved alert severity classification
- More advanced detection rules
- Configurable detection thresholds
- Improved input validation
- Continuous integration using GitHub Actions
- Additional security-focused automated tests

## Security and Responsible Use

This project is intended for educational purposes and defensive security monitoring.

Only analyse authentication logs that you own or are explicitly authorised to access.

The example log data should be fictional and must not contain real credentials or sensitive information.

## Author

Jake R3026

Developed as part of an ongoing cybersecurity and secure software development learning portfolio.