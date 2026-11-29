#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Writes the tray icons (crates/gui/icons/tray-*.svg).

A shield shows the vault: grey (no vault open or locked yet), green with a
closed lock (vault on the card, locked), orange with an open lock (vault
unlocked). A badge at the bottom right shows the rest: red cross = no
reader, blue plus = empty card, red "!" = a problem, grey dash = the card
is away while the vault is open. A blue shield with a key: SSH agent mode
(the vault is locked for reading while its keys are in the agent).

It also writes the large "place your card" picture of the start page
(place-card.svg): a card coming down onto a reader.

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


# The start page while the reader waits for a card: a card (with the
# contactless symbol) tilted above a reader, an arrow pointing down.
PLACE_CARD = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">'
    # reader with its antenna field and a green "ready" LED
    '<rect x="4" y="43" width="56" height="15" rx="4" fill="#5d6d6e"/>'
    '<rect x="11" y="46" width="34" height="6" rx="2" fill="#95a5a6"/>'
    '<circle cx="52" cy="50.5" r="2" fill="#27ae60"/>'
    # card, tilted, on its way down
    '<g transform="rotate(-12 26 21)">'
    '<rect x="8" y="9" width="36" height="23" rx="3" fill="#3daee9" stroke="#1d6fa5" stroke-width="1.5"/>'
    '<g fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round">'
    '<path d="M16 16.5 A6 6 0 0 1 16 24.5"/>'
    '<path d="M20.5 13.5 A10 10 0 0 1 20.5 27.5"/>'
    '<path d="M25 10.8 A14 14 0 0 1 25 30.2" opacity="0.7"/>'
    '</g>'
    '<path d="M31 27 H39" stroke="#fff" stroke-width="2" stroke-linecap="round" opacity="0.8"/>'
    '</g>'
    # arrow: put it down
    '<path d="M53 8 V33 M47 27 L53 33 L59 27" fill="none" stroke="#27ae60" stroke-width="3" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    '</svg>\n'
)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for name, (shield, lock, badge) in ICONS.items():
        (OUT / f"{name}.svg").write_text(svg(shield, lock, badge))
        print(OUT / f"{name}.svg")
    (OUT / "place-card.svg").write_text(PLACE_CARD)
    print(OUT / "place-card.svg")


if __name__ == "__main__":
    main()
