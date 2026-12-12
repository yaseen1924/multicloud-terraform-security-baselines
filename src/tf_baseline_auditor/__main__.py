"""Module entrypoint for `python -m tf_baseline_auditor`."""

import sys

from tf_baseline_auditor.cli import main

if __name__ == "__main__":
    sys.exit(main())
