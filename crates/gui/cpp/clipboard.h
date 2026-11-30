// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "rust/cxx.h"
#include <cstdint>

// Put a secret into the clipboard, marked for KDE's clipboard history
// (Klipper) as a password, so it is not kept there. Starts counting reads.
void clipboard_set_secret(rust::Slice<const std::uint8_t> utf8);
// How often the text was fetched since it was set (on Wayland/X11 every
// paste asks the owner for the data): reads close together count once, and
// the first second - the desktop's own clipboard history and Xwayland
// bridge - does not count.
std::uint32_t clipboard_reads();
// Empty the clipboard if it still holds our secret; false if something
// else was copied meanwhile (then it is left alone).
bool clipboard_clear();
