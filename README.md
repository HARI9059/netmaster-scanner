
# Hari Master Network Pentesting

A modular Python-based framework for authorized network security assessments. It provides subnet calculations, target validation, host discovery, bounded TCP port scanning, and automated assessment reporting.

## Features

- IPv4 and IPv6 subnet calculations.
- IP address and CIDR validation.
- Configurable subnet-size limits.
- Nmap-based host discovery.
- Bounded TCP connect port scanning.
- JSON, CSV, and HTML report generation.
- YAML-based configuration.
- Command-line interface.
- Unit tests for core functionality and safety controls.

## Project Structure

```text
hari-s-master-network-pentesting/
├── config/
│   └── settings.yaml
├── docs/
├── reports/
├── src/
│   └── master_pentest/
│       ├── core/
│       ├── integrations/
│       │   └── network/
│       ├── modules/
│       │   ├── discovery/
│       │   ├── enumeration/
│       │   ├── reporting/
│       │   ├── scanning/
│       │   ├── subnet/
│       │   └── vulnerability/
│       ├── utils/
│       └── cli.py
├── tests/
│   └── unit/
├── pyproject.toml
├── requirements.txt
├── README.md
├── LICENSE
└── .gitignore
```

## Requirements

- Python 3.11 or newer.
- pip.
- Nmap 7.x or compatible version for host discovery.
- Linux, macOS, or Windows with the required dependencies.

## Installation

Clone the repository:

```bash
git clone git@github.com:HARI9059/hari-s-master-network-pentesting.git
cd hari-s-master-network-pentesting
```

Create a virtual environment:

```bash
python3 -m venv .venv
```

Activate it on Linux:

```bash
source .venv/bin/activate
```

Install the framework:

```bash
python -m pip install --upgrade pip
python -m pip install -e .
```

Install Nmap on Kali Linux or Debian-based systems:

```bash
sudo apt update
sudo apt install nmap
```

Verify installation:

```bash
master-pentest version
master-pentest --help
nmap --version
```

## Configuration

The default configuration is located at:

```text
config/settings.yaml
```

Important settings:

| Setting | Description |
|---|---|
| require_authorized_scope | Requires authorized assessment workflow |
| fail_closed | Enforces fail-closed safety configuration |
| max_subnet_addresses | Maximum permitted target network size |
| default_timeout_seconds | Default operation timeout |
| discovery_enabled | Enables or disables Nmap discovery |
| executable | Nmap executable name |
| output_directory | Default report directory |

Review the configuration before conducting an assessment.

## Command Reference

### 1. Display version

```bash
master-pentest version
```

### 2. Calculate an IPv4 subnet

```bash
master-pentest subnet 192.168.1.0/24
```

### 3. Calculate an IPv6 subnet

```bash
master-pentest subnet 2001:db8::/64
```

### 4. Validate a target

```bash
master-pentest scope-check 192.0.2.10
```

Scope validation checks target syntax and configured network-size limits. It does not prove that you have permission to assess the target.

### 5. Discover network hosts

```bash
master-pentest discover 192.0.2.10
```

The command requires operator confirmation before running Nmap host discovery.

### 6. Scan selected TCP ports

```bash
master-pentest scan 192.0.2.10 --ports 22,80,443
```

Scan a port range:

```bash
master-pentest scan 192.0.2.10 --ports 1000-1010
```

The scanner uses bounded TCP connection attempts and requires operator confirmation.

### 7. Generate reports

The report command accepts an existing JSON assessment data file.

HTML:

```bash
master-pentest report assessment.json --format html
```

JSON:

```bash
master-pentest report assessment.json --format json
```

CSV:

```bash
master-pentest report assessment.json --format csv
```

Choose a custom output directory:

```bash
master-pentest report assessment.json \
  --format html \
  --output-dir reports \
  --filename security-assessment
```

**Note:** Discovery and scanning currently display their results in the terminal. They do not automatically create the JSON input file required by the report command. The reporting module can generate reports from separately prepared assessment JSON data.

## Assessment JSON Example

Example input for the reporting module:

```json
{
  "metadata": {
    "target": "192.0.2.10"
  },
  "summary": {},
  "hosts": [
    {
      "address": "192.0.2.10",
      "state": "up",
      "hostname": "example-host"
    }
  ],
  "open_ports": [
    {
      "address": "192.0.2.10",
      "port": 443,
      "state": "open"
    }
  ],
  "errors": []
}
```

Save this example as `assessment.json` and use it as report input.

## Testing

Run all unit tests:

```bash
python -m unittest discover -s tests/unit -v
```

Compile source and tests:

```bash
python -m compileall -q src tests
```

The project currently has 78 passing unit tests in the development environment.

## Safety and Authorization

This framework is intended only for authorized security assessments.

- Obtain explicit written permission before testing any network.
- Define and verify the approved target scope.
- Do not scan networks outside the authorized scope.
- Review configuration and scan limits before execution.
- Operator confirmation is an additional safeguard, not proof of authorization.
- Use test environments and systems you own or are explicitly authorized to assess.
- Do not use this framework for unauthorized access, disruption, or exploitation.

Documentation examples using `192.0.2.0/24` belong to the IPv4 documentation address range and are not real production targets.

## Current Limitations

- Host discovery currently uses Nmap.
- TCP scanning is a bounded connect scanner.
- Reporting consumes existing JSON assessment data.
- Discovery and scanning do not yet automatically export assessment data.
- Vulnerability assessment and additional integrations are planned future work.

## Disclaimer

The author is not responsible for misuse of this software. Users are responsible for complying with applicable laws, regulations, and authorization requirements.

## License

See the [LICENSE](LICENSE) file for license terms.
