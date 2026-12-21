import argparse
import ctypes
import logging
import os
import subprocess
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path

from agent.secure_store import config_path, data_dir, load, private_dir, system_tool

NAME = "CloudSentinelAgent"
log = logging.getLogger("cloudsentinel.agent")


def manage(args):
    if os.name != "nt":
        raise SystemExit("Service management requires Windows.")
    sc = system_tool("sc.exe")
    output = subprocess.DEVNULL if args.quiet else None
    action = args.action
    if action == "install":
        # LocalSystem must execute an administrator-controlled installation.
        folder = Path(os.environ["ProgramFiles"]) / "CloudSentinel"
        exe = folder / "cloudsentinel-agent.exe"
        if not exe.is_file() or exe.resolve() != exe:
            raise SystemExit(f"Install the executable in {folder} first.")
        load()  # Migrate the enrolling administrator's legacy profile before SCM switches identity.
        subprocess.run([sc, "create", NAME, "binPath=", f'"{exe}" service-host',
                        "start=", "delayed-auto", "obj=", "LocalSystem"], check=True, stdout=output)
        try:
            subprocess.run([sc, "failure", NAME, "reset=", "86400", "actions=",
                            "restart/60000/restart/60000/restart/300000"], check=True, stdout=output)
            subprocess.run([sc, "failureflag", NAME, "0"], check=True, stdout=output)
        except subprocess.CalledProcessError:
            subprocess.run([sc, "delete", NAME], check=False)
            raise
        return 0
    verb = {"uninstall": "delete", "status": "query"}.get(action, action)
    return subprocess.run([sc, verb, NAME], stdout=output).returncode


def dispatch(args):
    if os.name != "nt":
        raise SystemExit("Service hosting requires Windows.")
    from ctypes import wintypes as w
    from agent.cli import cmd_run

    api = ctypes.WinDLL("advapi32", use_last_error=True)
    control_fn = ctypes.WINFUNCTYPE(w.DWORD, w.DWORD, w.DWORD, w.LPVOID, w.LPVOID)
    main_fn = ctypes.WINFUNCTYPE(None, w.DWORD, ctypes.POINTER(w.LPWSTR))

    class Status(ctypes.Structure):
        _fields_ = [(key, w.DWORD) for key in (
            "type", "state", "controls", "error", "specific", "checkpoint", "hint")]

    class Entry(ctypes.Structure):
        _fields_ = [("name", w.LPWSTR), ("main", main_fn)]

    register = api.RegisterServiceCtrlHandlerExW
    register.argtypes = [w.LPCWSTR, control_fn, w.LPVOID]
    register.restype = w.HANDLE
    publish = api.SetServiceStatus
    publish.argtypes = [w.HANDLE, ctypes.POINTER(Status)]
    publish.restype = w.BOOL
    start = api.StartServiceCtrlDispatcherW
    start.argtypes = [ctypes.POINTER(Entry)]
    start.restype = w.BOOL

    stop = threading.Event()
    handle = None
    checkpoint = 0

    def report(state, code=0):
        nonlocal checkpoint
        pending = state in (2, 3)
        checkpoint = checkpoint + 1 if pending else 0
        status = Status(0x10, state, 5 if state == 4 else 0, 1066 if code else 0,
                        code, checkpoint, 90000 if pending else 0)
        if not publish(handle, ctypes.byref(status)):
            raise ctypes.WinError(ctypes.get_last_error())

    @control_fn
    def control(code, event, data, context):
        if code in (1, 5):  # STOP, SHUTDOWN
            stop.set()
        return 0

    @main_fn
    def service_main(argc, argv):
        nonlocal handle
        handle = register(NAME, control, None)
        if not handle:
            return
        result = 1

        def run():
            nonlocal result
            try:
                result = cmd_run(argparse.Namespace(posture_interval=300, max_loops=0), stop, config=config)
            except (Exception, SystemExit) as exc:
                log.error("Agent stopped (%s). Check enrollment and storage permissions.", type(exc).__name__)

        try:
            report(2)
            directory = data_dir()
            path = config_path()
            if path != directory / "agent.dat":
                private_dir(directory)
            config = load(path)
            private_dir(directory / "logs")
            with_log = RotatingFileHandler(directory / "logs" / "agent.log", maxBytes=1024*1024,
                                          backupCount=5, encoding="utf-8")
            logging.basicConfig(level=logging.INFO, handlers=[with_log], force=True,
                                format="%(asctime)s %(levelname)s %(message)s")
            worker = threading.Thread(target=run)
            report(4)
            worker.start()
            while worker.is_alive():
                if stop.is_set():
                    report(3)
                worker.join(1)
        finally:
            stop.set()
            report(1, result)

    table = (Entry * 2)(Entry(NAME, service_main), Entry())
    if not start(table):
        raise ctypes.WinError(ctypes.get_last_error())
    return 0
