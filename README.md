# piBlocker

A lightweight Raspberry Pi DNS ad blocker.

## What It Does

- Listens for DNS requests on your Pi
- Checks domains against `blocklist.txt`
- Blocks matching domains with a sinkhole response
- Forwards allowed requests to an upstream DNS server
