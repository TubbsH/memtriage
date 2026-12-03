# PyInstaller spec for the Windows build.  Build with:  packaging\build.ps1
#
# Produces dist\memtriage\ with two executables sharing one runtime folder:
#   memtriage.exe      the desktop app (windowed)
#   memtriage-cli.exe  the command line, and the bundled Volatility runner
# A folder build (not one-file) starts fast and is far less likely to be flagged by
# antivirus than a self-extracting single exe.

from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

ROOT = Path(SPECPATH).parent
ICON = str(ROOT / "src" / "memtriage" / "gui" / "memtriage.ico")

# Volatility finds its plugins by walking its package folders for .py files, so the
# sources must exist on disk inside the bundle, not only as compiled modules.
datas = collect_data_files("volatility3", include_py_files=True)
datas += collect_data_files("memtriage")  # scoring.yaml, icon
# Volatility plugins memtriage ships (run by the bundled Volatility with -p), kept as .py
datas += collect_data_files("memtriage", include_py_files=True, includes=["volplugins/*.py"])
datas += copy_metadata("volatility3")
# volatility3.plugins / volatility3.symbols are aliases whose __path__ points into
# volatility3.framework; the real modules are collected under that name, and the
# aliases resolve from the bundled sources at run time.
ALIASES = ("volatility3.plugins.", "volatility3.symbols.")
hiddenimports = [m for m in collect_submodules("volatility3") if not m.startswith(ALIASES)]
hiddenimports += collect_submodules("memtriage")

# Optional Ghidra stage: bundle PyGhidra and JPype (the Python <-> Java bridge) when they
# are installed in the build environment. Ghidra itself is installed separately.
try:
    hiddenimports += collect_submodules("pyghidra") + collect_submodules("jpype")
    hiddenimports += ["_jpype"]
    datas += collect_data_files("pyghidra") + collect_data_files("jpype")
    datas += copy_metadata("pyghidra") + copy_metadata("jpype1")
    # JPype's Java half lives beside the package (site-packages/org.jpype.jar) and is
    # looked up one folder above jpype/, i.e. the bundle root.
    import jpype as _jpype
    _jar = Path(_jpype.__file__).parent.parent / "org.jpype.jar"
    if _jar.exists():
        datas += [(str(_jar), ".")]
except Exception:  # noqa: BLE001 (build without the Ghidra stage)
    print("PyGhidra not installed: building without the Ghidra stage")

a = Analysis(
    [str(ROOT / "packaging" / "entry.py")],
    pathex=[str(ROOT / "src")],
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=[
        "tkinter", "pytest", "pytestqt", "IPython", "ruff",
        # Qt modules memtriage never uses (kept out to save ~200 MB)
        "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebChannel",
        "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtQuickWidgets", "PySide6.QtPdf",
        "PySide6.QtMultimedia", "PySide6.Qt3DCore", "PySide6.QtCharts",
        "PySide6.QtDataVisualization", "PySide6.QtNetwork", "PySide6.QtOpenGL",
        "PySide6.QtSql", "PySide6.QtTest", "PySide6.QtXml", "PySide6.QtBluetooth",
        "PySide6.QtPositioning", "PySide6.QtSerialPort", "PySide6.QtSvg",
    ],
    noarchive=False,
)
pyz = PYZ(a.pure)

common = dict(exclude_binaries=True, icon=ICON, upx=False, debug=False, strip=False)
gui = EXE(pyz, a.scripts, [], name="memtriage", console=False, **common)
cli = EXE(pyz, a.scripts, [], name="memtriage-cli", console=True, **common)

coll = COLLECT(gui, cli, a.binaries, a.datas, name="memtriage", upx=False)
