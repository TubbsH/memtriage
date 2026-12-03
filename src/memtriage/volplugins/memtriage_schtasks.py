"""Scheduled tasks on 32-bit Windows too.

A Volatility 3 plugin shipped with memtriage and run with ``vol -p <this folder>``. It is
``windows.registry.scheduled_tasks`` unchanged, except that its kernel requirement accepts
32-bit images: Volatility 2.28 lists the architectures as ``["Intel33", "Intel64"]`` (a
typo), so the original refuses every 32-bit memory image.
"""

from __future__ import annotations

from volatility3.framework.configuration import requirements
from volatility3.plugins.windows.registry import scheduled_tasks


class ScheduledTasks(scheduled_tasks.ScheduledTasks):
    """Decodes scheduled task information from the registry (32-bit images too)."""

    @classmethod
    def get_requirements(cls):
        out = []
        for req in super().get_requirements():
            if isinstance(req, requirements.ModuleRequirement) and req.name == "kernel":
                req = requirements.ModuleRequirement(
                    name="kernel", description=req.description,
                    architectures=["Intel32", "Intel64"])
            out.append(req)
        return out
