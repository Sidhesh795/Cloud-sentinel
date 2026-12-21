"""Local device credentials. The Windows service and enrolling admin share machine DPAPI."""
import ctypes
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path

WINDOWS = os.name == "nt"
ENTROPY = b"CloudSentinel/device-config/v1"


def data_dir():
    return Path(os.environ["ProgramData"]) / "CloudSentinel"


def config_path():
    override = os.getenv("CLOUDSENTINEL_AGENT_CONFIG")
    if override:
        return Path(override)
    return data_dir() / "agent.dat" if WINDOWS else Path.home() / ".cloudsentinel" / "agent.json"


def system_tool(name):
    return str(Path(os.environ["SystemRoot"]) / "System32" / name)


def private_dir(path):
    """Atomically create with a protected DACL, then verify even existing directories."""
    from ctypes import wintypes as w

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", w.DWORD), ("descriptor", w.LPVOID), ("inherit", w.BOOL)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    security = ctypes.WinDLL("advapi32", use_last_error=True)
    create_sd = security.ConvertStringSecurityDescriptorToSecurityDescriptorW
    create_sd.argtypes = [w.LPCWSTR, w.DWORD, ctypes.POINTER(w.LPVOID), ctypes.POINTER(w.DWORD)]
    create_sd.restype = w.BOOL
    create_dir = kernel.CreateDirectoryW
    create_dir.argtypes = [w.LPCWSTR, ctypes.POINTER(SecurityAttributes)]
    create_dir.restype = w.BOOL
    read_sd = security.GetNamedSecurityInfoW
    read_sd.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.POINTER(w.LPVOID),
                        ctypes.POINTER(w.LPVOID), ctypes.POINTER(w.LPVOID),
                        ctypes.POINTER(w.LPVOID), ctypes.POINTER(w.LPVOID)]
    read_sd.restype = w.DWORD
    to_string = security.ConvertSecurityDescriptorToStringSecurityDescriptorW
    to_string.argtypes = [w.LPVOID, w.DWORD, w.DWORD, ctypes.POINTER(w.LPWSTR), ctypes.POINTER(w.DWORD)]
    to_string.restype = w.BOOL
    free = kernel.LocalFree
    free.argtypes = [w.LPVOID]
    free.restype = w.LPVOID

    dacl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    expected = w.LPVOID()
    actual = w.LPVOID()
    rendered = w.LPWSTR()
    try:
        if not create_sd("O:BA" + dacl, 1, ctypes.byref(expected), None):
            raise ctypes.WinError(ctypes.get_last_error())
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), expected, False)
        if not create_dir(str(path), ctypes.byref(attributes)):
            error = ctypes.get_last_error()
            if error != 183:  # ERROR_ALREADY_EXISTS
                raise ctypes.WinError(error)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise PermissionError("Expected a directory without a reparse point")
        # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        flags = 1 | 4
        error = read_sd(str(path), 1, flags, None, None, None, None, ctypes.byref(actual))
        if error:
            raise ctypes.WinError(error)
        if not to_string(actual, 1, flags, ctypes.byref(rendered), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if rendered.value not in ("O:BA" + dacl, "O:SY" + dacl):
            raise PermissionError("Unsafe data directory owner or permissions")
    finally:
        free(rendered)
        free(actual)
        free(expected)


def _crypt(data, protect):
    from ctypes import wintypes as w

    class Blob(ctypes.Structure):
        _fields_ = [("length", w.DWORD), ("data", ctypes.c_void_p)]

    source = ctypes.create_string_buffer(data)
    entropy = ctypes.create_string_buffer(ENTROPY)
    result = Blob()
    lib = ctypes.WinDLL("crypt32", use_last_error=True)
    fn = lib.CryptProtectData if protect else lib.CryptUnprotectData
    ptr = ctypes.POINTER(Blob)
    fn.argtypes = [ptr, ctypes.c_void_p, ptr, ctypes.c_void_p, ctypes.c_void_p, w.DWORD, ptr]
    fn.restype = w.BOOL
    free = ctypes.WinDLL("kernel32").LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    if not fn(ctypes.byref(Blob(len(data), ctypes.addressof(source))), None,
              ctypes.byref(Blob(len(ENTROPY), ctypes.addressof(entropy))), None, None,
              5 if protect else 1, ctypes.byref(result)):  # UI_FORBIDDEN | LOCAL_MACHINE on save
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.data, result.length)
    finally:
        ctypes.memset(result.data, 0, result.length)
        free(result.data)


def save(cfg, path=None):
    path = path or config_path()
    raw = json.dumps(cfg).encode()
    if WINDOWS and path == data_dir() / "agent.dat":
        private_dir(path.parent)
    else:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if WINDOWS:
        raw = _crypt(raw, True)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            if WINDOWS and path != data_dir() / "agent.dat":
                subprocess.run([system_tool("icacls.exe"), name, "/inheritance:r", "/grant:r",
                                "*S-1-5-18:F", "*S-1-5-32-544:F", "*S-1-3-4:F"], check=True,
                               stdout=subprocess.DEVNULL)
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def _legacy_path():
    root = os.getenv("LOCALAPPDATA")
    return Path(root) / "CloudSentinel" / "agent.json" if root else None


def _erase(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Unsafe legacy credential path")
    with path.open("r+b") as out:
        out.write(bytes(info.st_size))
        out.flush()
        os.fsync(out.fileno())
    path.unlink()


def load(path=None):
    path = path or config_path()
    default = WINDOWS and path == data_dir() / "agent.dat"
    if default:
        private_dir(path.parent)
    legacy = _legacy_path() if default else None
    if WINDOWS and not default:
        # Preserve a verified encrypted copy across interruption during erasure.
        staged = path.with_name(path.name + ".dpapi")
        if staged.exists():
            recovered = json.loads(_crypt(staged.read_bytes(), False))
            if path.exists():
                _erase(path)
            os.replace(staged, path)
            return recovered
        if path.exists() and path.read_bytes().lstrip().startswith(b"{"):
            cfg = json.loads(path.read_bytes())
            save(cfg, staged)
            if json.loads(_crypt(staged.read_bytes(), False)) != cfg:
                raise OSError("Unable to verify credential migration")
            _erase(path)
            os.replace(staged, path)
            return cfg
    if path.exists():
        raw = path.read_bytes()
        cfg = json.loads(_crypt(raw, False) if WINDOWS else raw)
        # Recover if the prior migration was interrupted after atomic replacement.
        if legacy and legacy.is_file() and json.loads(legacy.read_bytes()) == cfg:
            _erase(legacy)
        return cfg
    if legacy and legacy.is_file():
        cfg = json.loads(legacy.read_bytes())
        save(cfg, path)
        if json.loads(_crypt(path.read_bytes(), False)) != cfg:
            raise OSError("Unable to verify credential migration")
        _erase(legacy)
        return cfg
    raise SystemExit("Agent is not enrolled. Run the enroll command first.")
