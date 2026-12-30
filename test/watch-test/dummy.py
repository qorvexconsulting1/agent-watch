"""Harmless dummy process for the watcher test.

Takes a port and a watched folder from its arguments. It sleeps,
opens one local connection to a listener on that port, holds the
connection open, writes one new high entropy file into the watched
folder partway through, then sleeps again and exits.
"""

import os
import socket
import sys
import time
from pathlib import Path


def main(argv):
    port = int(argv[1])
    watched = Path(argv[2])
    time.sleep(2)
    sock = socket.create_connection(("127.0.0.1", port))
    time.sleep(2)
    payload = os.urandom(8192)
    target = watched / "module-new.bin"
    target.write_bytes(payload)
    time.sleep(6)
    sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
