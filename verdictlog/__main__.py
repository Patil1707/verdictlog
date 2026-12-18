"""Run the command line with `python -m verdictlog` (useful when pip's Scripts folder is not on PATH)."""

import sys

from .cli import main

sys.exit(main())
