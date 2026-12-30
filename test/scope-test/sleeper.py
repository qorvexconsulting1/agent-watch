"""Harmless sleeper process for the scope test.

Takes a number of seconds from its argument and sleeps for that
long, so the watcher has a live target process to watch. It
touches no files and opens no connections.
"""

import sys
import time


def main(argv):
    seconds = float(argv[1])
    time.sleep(seconds)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
