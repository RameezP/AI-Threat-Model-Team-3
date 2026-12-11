"""
Team 3 input loader.

Reads Team 1's approved artefacts (Option A JSON export, or Team 1's read API)
and Team 2's per-use-case export, checks them, and writes one self-contained
input folder per use case under ``team3/input/<product>/UC-0x/``.

Read-only towards Team 1 and Team 2: nothing here writes outside ``team3/``.
Standard library only, so it runs in any Python 3.11.
"""

from .errors import LoaderError  # noqa: F401
