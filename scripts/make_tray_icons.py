#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Writes the tray icons (crates/gui/icons/tray-*.svg).

A shield shows the vault: grey (no vault open or locked yet), green with a
closed lock (vault on the card, locked), orange with an open lock (vault
unlocked). A badge at the bottom right shows the rest: red cross = no
reader, blue plus = empty card, red "!" = a problem, grey dash = the card
is away while the vault is open. A blue shield with a key: SSH agent mode
(the vault is locked for reading while its keys are in the agent).

    scripts/make_tray_icons.py
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "crates/gui/icons"

SHIELD = "M16 2 L27 6.5 V15 C27 22 22.5 27 16 30 C9.5 27 5 22 5 15 V6.5 Z"
COLORS = {
    "grey": ("#95a5a6", "#5d6d6e"),
    "green": ("#27ae60", "#1b7a43"),
    "orange": ("#f67400", "#a34d00"),
    "blue": ("#3daee9", "#1d6fa5"),
}
BADGE = {"red": "#da4453", "blue": "#3daee9", "grey": "#7f8c8d"}

LOCK_BODY = '<rect x="11" y="14" width="10" height="8" rx="1.5" fill="#fff"/>'
LOCK_CLOSED = '<path d="M13 14 V11.5 A3 3 0 0 1 19 11.5 V14" fill="none" stroke="#fff" stroke-width="2"/>'
KEY = ('<circle cx="12.6" cy="12.6" r="3.4" fill="none" stroke="#fff" stroke-width="2.2"/>'
       '<path d="M15 15 L21.5 21.5 M18.3 18.3 L20.1 16.5 M20.3 20.3 L22.1 18.5" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/>')
LOCK_OPEN = '<path d="M19 14 V11 A3 3 0 0 0 13 11 V11.6" fill="none" stroke="#fff" stroke-width="2"/>'

SYMBOL = {
    "x": '<path d="M21.2 21.2 L26.8 26.8 M26.8 21.2 L21.2 26.8" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/>',
    "!": '<path d="M24 20 V24.8" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/><circle cx="24" cy="27.6" r="1.25" fill="#fff"/>',
    "+": '<path d="M24 20.3 V27.7 M20.3 24 H27.7" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/>',
    "-": '<path d="M20.5 24 H27.5" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/>',
}

ICONS = {
    "tray-noreader": ("grey", None, ("red", "x")),
    "tray-nocard": ("grey", None, None),
    "tray-empty": ("grey", None, ("blue", "+")),
    "tray-problem": ("grey", None, ("red", "!")),
    "tray-locked": ("green", "closed", None),
    "tray-unlocked": ("orange", "open", None),
    "tray-unlocked-away": ("orange", "open", ("grey", "-")),
    "tray-unlocked-warn": ("orange", "open", ("red", "!")),
    # SSH agent mode (issue #17): the vault is locked for reading.
    "tray-agent": ("blue", "key", None),
    "tray-agent-away": ("blue", "key", ("grey", "-")),
    "tray-agent-warn": ("blue", "key", ("red", "!")),
}


def svg(shield, lock, badge):
    fill, stroke = COLORS[shield]
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32">',
        f'<path d="{SHIELD}" fill="{fill}" stroke="{stroke}" stroke-width="1.5" stroke-linejoin="round"/>',
    ]
    if lock == "key":
        parts.append(KEY)
    elif lock:
        parts.append(LOCK_BODY)
        parts.append(LOCK_CLOSED if lock == "closed" else LOCK_OPEN)
    if badge:
        color, symbol = badge
        parts.append(f'<circle cx="24" cy="24" r="7" fill="{BADGE[color]}" stroke="#fff" stroke-width="1.5"/>')
        parts.append(SYMBOL[symbol])
    parts.append("</svg>\n")
    return "".join(parts)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for name, (shield, lock, badge) in ICONS.items():
        (OUT / f"{name}.svg").write_text(svg(shield, lock, badge))
        print(OUT / f"{name}.svg")


if __name__ == "__main__":
    main()
