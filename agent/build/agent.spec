from pathlib import Path
import sys
from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo,
)

root = Path(SPECPATH).parents[1]
sys.path.insert(0, str(root))
from agent import __version__

v = (tuple(map(int, __version__.split("."))) + (0, 0, 0, 0))[:4]
resource = VSVersionInfo(
    ffi=FixedFileInfo(filevers=v, prodvers=v, mask=0x3f, flags=0, OS=0x40004, fileType=1, subtype=0, date=(0, 0)),
    kids=[StringFileInfo([StringTable("040904B0", [
        StringStruct("ProductName", "CloudSentinel Agent"), StringStruct("FileVersion", __version__),
        StringStruct("ProductVersion", __version__)])]), VarFileInfo([VarStruct("Translation", [1033, 1200])])],
)
analysis = Analysis([str(root / "agent/build/entry.py")], pathex=[str(root)])
exe = EXE(PYZ(analysis.pure), analysis.scripts, analysis.binaries, analysis.datas, [],
          name="cloudsentinel-agent", console=False, version=resource, upx=False)
