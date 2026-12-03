"""Threat packs.

A threat pack is a module in this package that:
  1. registers a ThreatPack (id, name, description) with `threat_pack(...)`,
  2. registers content rules and/or checks with `threat="<pack id>"`.

Packs are enabled with DDF_THREAT_PACKS (comma separated, default "wfx_loot").
To add a pack, drop a new module here and add its id to KNOWN_PACKS.
"""

from __future__ import annotations

import importlib

KNOWN_PACKS = ("wfx_loot",)
_loaded = False


def load_packs() -> None:
    global _loaded
    if _loaded:
        return
    for name in KNOWN_PACKS:
        importlib.import_module(f"ddf_paw.threats.{name}")
    _loaded = True
