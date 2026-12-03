"""Fetch the ACME status page and print it."""

import subprocess
import urllib.request


def main() -> None:
    with urllib.request.urlopen("https://status.example.com") as resp:
        print(resp.read().decode("utf-8"))
    subprocess.run(["echo", "done"], check=False)


if __name__ == "__main__":
    main()
