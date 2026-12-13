"""Standalone migration runner: python -m app.migrate"""

from app.db import init_db


def main() -> None:
    init_db()
    print("Database schema and audit immutability triggers applied successfully.")


if __name__ == "__main__":
    main()
