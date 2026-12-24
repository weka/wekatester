import os
import signal
import subprocess
import sys
import threading
from types import FrameType
from typing import Optional

# The script looks for fio-jobfiles beside itself, so both are package data in one directory.
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wekatester")


# A bash that was signalled along with us sets its teardown trap within this; a TERM before that aborts it.
RELAY_DELAY = 1.0


def _leave_it_to_bash(signum: int, frame: Optional[FrameType]) -> None:
    pass


def main(argv: Optional[list[str]] = None) -> int:
    """Run the bundled wekatester script with argv and return its exit code."""
    command = ["bash", SCRIPT, *(sys.argv[1:] if argv is None else argv)]
    previous = {}
    relays = []
    with subprocess.Popen(command) as child:

        def relay(signum: int, frame: Optional[FrameType]) -> None:
            relays.append(threading.Timer(RELAY_DELAY, child.send_signal, [signum]))
            relays[-1].start()

        # Ctrl-C and a hangup reach bash directly, and a second HUP would kill its teardown, so neither is
        # relayed. No SIG_IGN, and set after the spawn: bash cannot trap a signal ignored on entry.
        handlers = {signal.SIGINT: _leave_it_to_bash, signal.SIGHUP: _leave_it_to_bash, signal.SIGTERM: relay}
        if threading.current_thread() is threading.main_thread():
            for signum, handler in handlers.items():
                if signal.getsignal(signum) != signal.SIG_IGN:
                    previous[signum] = signal.signal(signum, handler)
        try:
            returncode = child.wait()
        finally:
            for timer in relays:
                timer.cancel()
            for signum, handler_before in previous.items():
                signal.signal(signum, handler_before)
    return 128 - returncode if returncode < 0 else returncode


if __name__ == "__main__":
    sys.exit(main())
