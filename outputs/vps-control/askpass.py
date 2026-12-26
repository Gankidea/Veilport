#!/usr/bin/env python3
"""OpenSSH reads a one-time bootstrap password from this child process."""
import os
print(os.environ.get("VPS_CONTROL_INITIAL_PASSWORD", ""))
