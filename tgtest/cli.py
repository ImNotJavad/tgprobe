"""Backwards-compatibility CLI entrypoint (`python -m tgtest.cli`)."""

from tgprobe.cli import build_parser, main

__all__ = ["build_parser", "main"]

if __name__ == "__main__":
    main()
