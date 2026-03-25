"""Application entrypoint module."""

from __future__ import annotations

from cli import main as cli_main


def main() -> int:
	"""Run CLI main for direct module execution."""
	# Future improvement: wire this entrypoint to Flask/FastAPI UI controllers.

	return cli_main()


if __name__ == "__main__":
	raise SystemExit(main())

