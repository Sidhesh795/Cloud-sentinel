"""Windowless service executable, also usable from an administrator's console."""
import ctypes
import os
import sys

from agent.cli import main

if __name__ == "__main__":
    if "service-host" not in sys.argv:
        # Keep redirected handles where available. Attach to the launching
        # console for interactive commands in a windowless PyInstaller build.
        ctypes.windll.kernel32.AttachConsole(-1)
        for number, name in ((1, "stdout"), (2, "stderr")):
            if getattr(sys, name) is None:
                try:
                    stream = os.fdopen(os.dup(number), "w", encoding="utf-8", buffering=1)
                except OSError:
                    try:
                        stream = open("CONOUT$", "w", encoding="utf-8", buffering=1)
                    except OSError:
                        stream = open(os.devnull, "w")
                setattr(sys, name, stream)
    raise SystemExit(main())
