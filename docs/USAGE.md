# Usage Guide

All network assessment commands must be used only against systems for which explicit authorization has been obtained.

## Version

    master-pentest version

## Subnet Calculation

IPv4:

    master-pentest subnet 192.168.1.0/24

IPv6:

    master-pentest subnet 2001:db8::/64

## Target Validation

    master-pentest scope-check 192.0.2.10

This checks address syntax and configured subnet-size limits. It does not verify ownership or permission.

## Host Discovery

    master-pentest discover 192.0.2.10

The CLI requests operator confirmation before Nmap discovery.

## TCP Port Scanning

Selected ports:

    master-pentest scan 192.0.2.10 --ports 22,80,443

Port range:

    master-pentest scan 192.0.2.10 --ports 1000-1010

The scanner performs bounded TCP connection attempts and requires operator confirmation.

## Report Generation

The report command requires an existing JSON assessment file.

HTML:

    master-pentest report assessment.json --format html

JSON:

    master-pentest report assessment.json --format json

CSV:

    master-pentest report assessment.json --format csv

Custom output:

    master-pentest report assessment.json --format html --output-dir reports --filename assessment

## Reporting Limitation

Discovery and scanning currently display results in the terminal. They do not automatically export assessment results to JSON.

The reporting module accepts separately prepared JSON assessment data.

## Authorization

Before any network assessment:

1. Obtain explicit permission.
2. Confirm the approved IP addresses and CIDR ranges.
3. Review configured subnet-size limits.
4. Use only approved targets.
5. Stop testing if authorization or scope is unclear.
