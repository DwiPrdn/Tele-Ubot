#!/usr/local/bin/radp-worker
import os
import sys

BASE = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
if BASE not in sys.path:
    sys.path.insert(0, BASE)

import ubot_core

if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--login":
        ubot_core.run_login()
    elif len(sys.argv) >= 3 and sys.argv[1] == "--migrate":
        ubot_core.run_login(migrate_path=sys.argv[2])
    else:
        ubot_core.run_main()
