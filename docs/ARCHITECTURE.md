# Framework Architecture

## Overview

Hari Master Network Pentesting is a modular Python framework designed for authorized network security assessments.

The application separates command-line handling, target validation, network integrations, assessment modules, and reporting.

## Main Components

### CLI

File:

    src/master_pentest/cli.py

Provides the following commands:

- version
- subnet
- scope-check
- discover
- scan
- report

### Core

Directory:

    src/master_pentest/core/

Responsibilities:

- Configuration loading
- Target validation
- Subnet-size enforcement
- Central assessment controls

### Network Integrations

Directory:

    src/master_pentest/integrations/network/

Currently includes:

- Nmap host discovery integration

### Discovery

Directory:

    src/master_pentest/modules/discovery/

Provides the public discovery module interface.

### Scanning

Directory:

    src/master_pentest/modules/scanning/

Currently includes a bounded TCP connect scanner.

### Subnet

Directory:

    src/master_pentest/modules/subnet/

Provides IPv4 and IPv6 subnet calculations.

### Reporting

Directory:

    src/master_pentest/modules/reporting/

Generates:

- JSON reports
- CSV reports
- HTML reports

Reports are generated from existing JSON assessment data.

### Configuration

File:

    config/settings.yaml

Contains application settings, safety limits, Nmap settings, reporting settings, and logging settings.

## Safety Architecture

- Targets are validated before assessment.
- Configured subnet-size limits are enforced.
- Network scanning APIs require explicit operator authorization confirmation.
- CLI commands request confirmation before scanning.
- Scanner concurrency and probe counts are bounded.
- Invalid configuration and target input fail closed.

Operator confirmation is an additional safeguard and does not independently establish legal authorization.

## Testing

Unit tests are maintained in:

    tests/unit/

Network operations are mocked in unit tests to avoid unintended network activity.
