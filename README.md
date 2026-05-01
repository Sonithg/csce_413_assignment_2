# CSCE 413 Assignment 2: Network Security

## Overview

This project explores network reconnaissance, man-in-the-middle traffic analysis, and defensive network security techniques in a Docker-based lab environment.

The completed assignment includes:

- A custom Python port scanner
- Discovery of hidden services in the Docker network
- MITM traffic capture of unencrypted MySQL communication
- Extraction and use of API tokens from plaintext traffic
- Port knocking to protect an SSH service
- An SSH honeypot to detect and log unauthorized login attempts

## Running the Environment

Start the lab environment:

```bash
sudo docker-compose up