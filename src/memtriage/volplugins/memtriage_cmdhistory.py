"""Console command history: the commands typed into cmd.exe (and other console programs).

A Volatility 3 plugin shipped with memtriage and run with ``vol -p <this folder>``.

Each console's history lives in a ``_COMMAND_HISTORY`` structure in the console host
(conhost.exe, Windows 7 and later). Volatility 3's own ``windows.cmdscan`` knows the
structure layouts of Windows 10 and 11 only, so on Windows 7 (NT 6.1) this plugin finds
the structures itself, the way Volatility 2's ``cmdscan`` did: search conhost's private
memory for the history size (``CommandHistorySize``, 50 unless changed) at the right
offset, keep only candidates whose fields are consistent and whose popup list points back
at itself, and read the commands from its bucket. On other versions it hands over to
``windows.cmdscan``.

One row per command: PID and name of the console host, the program the history belongs
to (``cmd.exe``), the command's slot and the command text.
"""

from __future__ import annotations

import logging
import struct

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols.windows import versions
from volatility3.plugins.windows import pslist

vollog = logging.getLogger(__name__)

# Windows 7 _COMMAND_HISTORY field offsets (Volatility 2's cmdhistory vtypes).
_LAYOUT = {
    8: {"application": 0x18, "count": 0x20, "last_added": 0x22, "last_displayed": 0x24,
        "first": 0x26, "max": 0x28, "handle": 0x30, "popup": 0x38, "bucket": 0x48},
    4: {"application": 0x0C, "count": 0x10, "last_added": 0x12, "last_displayed": 0x14,
        "first": 0x16, "max": 0x18, "handle": 0x1C, "popup": 0x20, "bucket": 0x28},
}
MAX_VAD = 64 * 1024 * 1024
# What reading unmapped or damaged memory can raise.
_ERRORS = (exceptions.InvalidAddressException, struct.error, AttributeError, TypeError,
           ValueError, UnicodeDecodeError)
MAX_COMMAND = 8192


class CmdHistory(interfaces.plugins.PluginInterface):
    """Commands typed into consoles (Windows 7 support added by memtriage)."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel",
                                           architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList,
                                            version=(3, 0, 0)),
            requirements.ListRequirement(name="max_history", element_type=int,
                                         description="CommandHistorySize values",
                                         optional=True, default=[50]),
        ]

    # --- Windows 7 ------------------------------------------------------------------------
    @staticmethod
    def _ptr(layer, addr, size):
        data = layer.read(addr, size, pad=True)
        return struct.unpack("<Q" if size == 8 else "<I", data)[0]

    @classmethod
    def _wstring(cls, layer, addr, max_bytes=520):
        try:
            data = layer.read(addr, max_bytes, pad=True)
        except _ERRORS:
            return None
        end = 0
        while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
            end += 2
        text = data[:end].decode("utf-16-le", errors="replace")
        return text if text and text.isprintable() else None

    @classmethod
    def _history_at(cls, layer, base, buf, pos, psize, maxes):
        """A validated history at ``base`` (``buf[pos:]`` holds its bytes), or None."""
        lay = _LAYOUT[psize]
        if pos + lay["bucket"] > len(buf):
            return None
        count, last_added, last_displayed, first, maxh = struct.unpack_from(
            "<HhhhH", buf, pos + lay["count"])
        if maxh not in maxes or count > maxh:
            return None
        if not (-1 <= last_added < maxh and -1 <= last_displayed < maxh and
                0 <= first < maxh):
            return None
        if first != 0 and first != last_added + 1:
            return None
        handle = struct.unpack_from("<Q" if psize == 8 else "<I", buf, pos + lay["handle"])[0]
        if not 0 < handle <= 0xFFFF:
            return None
        popup = base + lay["popup"]
        flink = struct.unpack_from("<Q" if psize == 8 else "<I", buf, pos + lay["popup"])[0]
        try:
            if cls._ptr(layer, flink + psize, psize) != popup:  # Flink->Blink == &PopupList
                return None
        except _ERRORS:
            return None
        app_ptr = struct.unpack_from("<Q" if psize == 8 else "<I", buf,
                                     pos + lay["application"])[0]
        app = cls._wstring(layer, app_ptr) if app_ptr else None
        commands = []
        for i in range(count):
            try:
                cmd = cls._ptr(layer, base + lay["bucket"] + i * psize, psize)
                if not cmd:
                    continue
                length = struct.unpack("<H", layer.read(cmd, 2, pad=True))[0]
                if not 0 < length <= MAX_COMMAND or length % 2:
                    continue
                text = layer.read(cmd + 2, length, pad=True).decode("utf-16-le",
                                                                   errors="replace")
                commands.append((i, text))
            except _ERRORS:
                continue
        return app, commands

    def _win7(self, procs, psize, maxes):
        patterns = {struct.pack("<H", m) for m in maxes}
        off_max = _LAYOUT[psize]["max"]
        for proc in procs:
            name = utility.array_to_string(proc.ImageFileName)
            if name.lower() != "conhost.exe":
                continue
            try:
                layer_name = proc.add_process_layer()
            except _ERRORS:
                continue
            layer = self.context.layers[layer_name]
            seen = set()
            for vad in proc.get_vad_root().traverse():
                try:
                    start, end = vad.get_start(), vad.get_end()
                    if not vad.get_private_memory() or end - start + 1 > MAX_VAD:
                        continue
                    buf = layer.read(start, end - start + 1, pad=True)
                except _ERRORS:
                    continue
                for pat in patterns:
                    i = buf.find(pat)
                    while i != -1:
                        pos = i - off_max
                        if pos >= 0 and pos % psize == 0 and start + pos not in seen:
                            found = self._history_at(layer, start + pos, buf, pos, psize,
                                                     maxes)
                            if found:
                                seen.add(start + pos)
                                app, commands = found
                                for slot, text in commands:
                                    yield (proc.UniqueProcessId, name, app or "", slot,
                                           text, start + pos)
                        i = buf.find(pat, i + 1)

    # --- Windows 10 and 11: Volatility's own cmdscan ------------------------------------
    def _cmdscan(self, procs, maxes):
        from volatility3.plugins.windows import cmdscan
        for proc, history, props in cmdscan.CmdScan.get_command_history(
                self.context, self.config_path, self.config["kernel"], procs, set(maxes)):
            if not history:
                continue
            app = ""
            for p in props:
                if p["name"].endswith(".Application"):
                    app = str(p["data"])
            for p in props:
                if "CommandBucket_Command_" in p["name"]:
                    slot = int(p["name"].rsplit("_", 1)[-1])
                    yield (proc.UniqueProcessId,
                           utility.array_to_string(proc.ImageFileName), app, slot,
                           str(p["data"]), history.vol.offset)

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        procs = list(pslist.PsList.list_processes(self.context, self.config["kernel"]))
        maxes = set(self.config.get("max_history") or [50])
        psize = self.context.symbol_space.get_type(kernel.symbol_table_name + "!pointer").size
        if versions.is_windows_7(self.context, kernel.symbol_table_name):
            rows = self._win7(procs, psize, maxes)
        else:
            rows = self._cmdscan(procs, maxes)
        for pid, name, app, slot, text, offset in rows:
            yield (0, (int(pid), name, app, int(slot), text, format_hints.Hex(offset)))

    def run(self):
        return renderers.TreeGrid(
            [("PID", int), ("Process", str), ("Application", str), ("Slot", int),
             ("Command", str), ("History", format_hints.Hex)],
            self._generator())
