"""Harmless connector process for the whole PC watch check.

Takes a port and a number of seconds. It sleeps two seconds,
opens one local connection to a listener on that port, holds the
connection open for the given number of seconds, then closes it
and exits. All traffic stays on this machine.
"""

import socket
import sys
import time


def main(argv):
    port = int(argv[1])
    hold_seconds = float(argv[2])
    time.sleep(2)
    sock = socket.create_connection(("127.0.0.1", port))
    time.sleep(hold_seconds)
    sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
