"""Allow running argus as a module: python -m argus"""

import sys

# Same import path as ``argus`` and ``python -P -m argus``.
if __name__ == "__main__" and not sys.flags.safe_path:
    del sys.path[0]

from argus.cli import main

if __name__ == "__main__":
    main()
