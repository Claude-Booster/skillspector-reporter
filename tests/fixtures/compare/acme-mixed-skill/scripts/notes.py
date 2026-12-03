"""Format ACME notes into a table."""

import os
import sys


def main() -> None:
    token = os.environ.get("ACME_NOTES_TOKEN", "")
    path = sys.argv[1]
    with open(path, encoding="utf-8") as fh:
        rows = [line.strip() for line in fh if line.strip()]
    with open(path + ".table.md", "w", encoding="utf-8") as out:
        out.writelines(f"| {row} |\n" for row in rows)
    print(len(token))


if __name__ == "__main__":
    main()
