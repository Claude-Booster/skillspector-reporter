"""Shared by the import-guard tests so the forbidden-module list cannot drift between them."""

FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "http", "requests", "httpx", "aiohttp", "ftplib",
                     "smtplib", "telnetlib", "ssl", "asyncio", "multiprocessing", "ctypes", "pty"}

# Frozen minimum: a test pins it, so dropping an entry shows up as a failure.
FROZEN_FORBIDDEN_MODULES = frozenset({"subprocess", "socket", "urllib", "http", "requests", "httpx", "aiohttp",
                                      "ftplib", "smtplib", "telnetlib", "ssl", "asyncio", "multiprocessing",
                                      "ctypes", "pty"})
