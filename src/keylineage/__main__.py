"""Module entry point for `python -m keylineage`."""

import sys

from .cli import main

sys.exit(main())
