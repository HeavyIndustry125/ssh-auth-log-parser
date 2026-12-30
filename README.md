# SSH & Auth Log Parser

A lightweight Python CLI tool that parses Linux `auth.log` files, extracts failed SSH login attempts, and flags potential brute-force bursts using a configurable sliding time window.

## Features
- **Brute-Force Detection:** Groups failed SSH attempts by source IP and triggers a `HIGH` alert when a threshold is met within a time window (default: 5 failures in 60 seconds).
- **Zero External Dependencies:** Uses only the Python standard library for parsing and reporting.
- **Flexible Reporting:** Prints a readable terminal summary and optionally exports results to JSON or CSV.
- **Tested:** Includes `pytest` unit tests covering alert detection and threshold behavior.

## Usage
```bash
python parser.py sample_auth.log
