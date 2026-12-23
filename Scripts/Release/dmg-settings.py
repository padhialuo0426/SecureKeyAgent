# SPDX-License-Identifier: Apache-2.0
files = [".build/SecureKeyAgent.app", ".build/dmg/Sources"]
symlinks = {"Applications": "/Applications"}
icon_locations = {"SecureKeyAgent.app": (150, 190), "Applications": (490, 190), "Sources": (320, 340)}
window_rect = ((180, 140), (640, 440))
background = ".build/dmg/background.png"
icon = ".build/SecureKeyAgent.app/Contents/Resources/Keys.icns"
icon_size = 96
text_size = 13
format = "UDZO"
