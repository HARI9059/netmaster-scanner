# Installation Guide

## Requirements

- Python 3.11 or newer
- pip
- Nmap for host discovery
- Git

## Clone the Repository

HTTPS:

    git clone https://github.com/HARI9059/hari-s-master-network-pentesting.git

SSH:

    git clone git@github.com:HARI9059/hari-s-master-network-pentesting.git

Enter the project directory:

    cd hari-s-master-network-pentesting

## Create Virtual Environment

    python3 -m venv .venv
    source .venv/bin/activate

## Install Dependencies

    python -m pip install --upgrade pip
    python -m pip install -e .

## Install Nmap

On Kali Linux or Debian-based systems:

    sudo apt update
    sudo apt install nmap

## Verify Installation

    master-pentest version
    master-pentest --help
    nmap --version

## Run Unit Tests

    python -m unittest discover -s tests/unit -v

## Troubleshooting

If the command is unavailable after installation:

    python -m pip install -e .

If Nmap is unavailable:

    which nmap
    nmap --version
