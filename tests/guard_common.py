"""Shared by the import-guard tests so the forbidden-module list cannot drift between them."""

FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "http", "requests", "httpx", "aiohttp", "ftplib",
                     "smtplib", "telnetlib", "ssl", "asyncio", "multiprocessing", "ctypes", "pty"}
