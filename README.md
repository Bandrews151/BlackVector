# BlackVector

**(README.md Will Be Updated When BlackVector is Complete/Released) -- 
Linux Host-Based Intrusion Detection & Security Monitoring**

BlackVector is a Python-based host security monitoring platform designed to identify suspicious activity, monitor system integrity, and provide actionable security visibility on Linux systems.

The project focuses on practical host-based detection through system telemetry, authentication monitoring, file integrity monitoring, and configurable detection rules.

BlackVector is being developed as a standalone, single-host application with both a command-line interface and a local web dashboard.

## Project Objectives

- Monitor system processes, users, services, and network activity.
- Identify suspicious authentication activity and repeated login failures.
- Monitor critical system files and directories for unauthorized changes.
- Establish SHA-256 file integrity baselines.
- Evaluate collected events against configurable detection rules.
- Generate structured security alerts with supporting evidence.
- Maintain historical event and alert records using SQLite.
- Provide command-line reporting and a local web dashboard.

## Planned Features

### System Monitoring
- Process and system resource monitoring.
- Listening network port detection.
- Logged-in user visibility.
- Local account and privileged group monitoring.
- System activity snapshots.

### Authentication Monitoring
- Linux authentication log analysis.
- Failed authentication detection.
- Repeated login failure identification.
- Successful authentication following repeated failures.
- Configurable detection thresholds.

### File Integrity Monitoring
- SHA-256 file hashing.
- Configurable monitored directories and files.
- File creation, modification, and deletion detection.
- Baseline initialization and management.
- File integrity change history.

### Detection Engine
- Configurable YAML-based detection rules.
- Severity classification.
- Threshold-based detection.
- Event correlation.
- Alert deduplication.
- Evidence-backed security findings.

### Reporting and Interfaces
- Command-line interface.
- SQLite event and alert storage.
- JSON report generation.
- Local web dashboard.
- Searchable security event history.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.12+ | Core application |
| psutil | System and process monitoring |
| PyYAML | Configuration management |
| SQLite | Local event and alert storage |
| hashlib | File integrity hashing |
| pytest | Automated testing |
| Ruff | Code quality and linting |
| Flask | Planned web dashboard |

## Architecture

BlackVector is organized into modular components:

- `collectors/` — Host telemetry collection.
- `monitoring/` — Authentication and file integrity monitoring.
- `detection/` — Detection rules, event analysis, and correlation.
- `database/` — SQLite database operations.
- `reporting/` — Security reports and data exports.
- `web/` — Local web dashboard.
- `config/` — Application settings and detection rules.
- `tests/` — Automated testing.
- `docs/` — Technical documentation and project design.

## Security Philosophy

BlackVector is designed around several principles:

- **Read-only by default:** Monitoring should not modify the host being inspected.
- **Least privilege:** Request only the permissions necessary for each operation.
- **Explainable detections:** Alerts should include evidence supporting the finding.
- **Configurable monitoring:** Users should control what is monitored and how detections are evaluated.
- **Local-first operation:** Security data and application storage remain on the monitored host by default.

## Development Status

BlackVector is currently under active development.

The initial development phase focuses on application architecture, configuration management, database foundations, and host telemetry collection.

Planned development milestones:

1. Project foundation and configuration.
2. Host telemetry collection.
3. Authentication monitoring and file integrity monitoring.
4. Detection engine and alert management.
5. CLI reporting and web dashboard.
6. Automated testing, security hardening, and documentation.

Features listed above represent project goals and are not necessarily implemented yet.

## Platform

Initial development targets Linux distributions based on Ubuntu, including Linux Mint.

Support for additional Linux distributions may be considered as the project evolves.

## License

BlackVector is released under the MIT License. See [LICENSE](LICENSE) for details.
