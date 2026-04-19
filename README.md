# piBlocker

A lightweight Raspberry Pi DNS ad blocker.

## What It Does

- Listens for DNS requests on your Pi
- Checks domains against `blocklist.txt`
- Blocks matching domains with a sinkhole response
- Forwards allowed requests to an upstream DNS server

## Files

- `dnsForwarding.py` - main DNS forwarding and blocking script
- `blocklist.txt` - list of domains to block

## Requirements

- Python 3
- `dnslib`

## Run

```bash
pip install dnslib
python dnsForwarding.py
```

## Notes

- Port `53` usually needs admin privileges
- Use port `5353` first if you want to test safely
- Edit `blocklist.txt` to add or remove blocked domains
