#!/usr/bin/env python3
"""Self-check a Bruce SD theme pack (JSON + assets) against the firmware parser.

Asserts: (a) the JSON parses; (b) every key this theme must set is present and is a
key the parser in src/core/theme.cpp actually reads (no dead/typo keys); (c) the
RGB565 colors are 1-4 hex digits and ledColor is 1-6 hex digits; (d) every referenced
asset file exists next to the JSON with a supported extension and non-zero size.

Usage: python3 -I tools/validate_theme.py [path/to/Theme.json]
Default target: sd_files/themes/Cyberpunk/140px/Cyberpunk.json
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
THEME_CPP = os.path.join(REPO, "src", "core", "theme.cpp")
DEFAULT_JSON = os.path.join(REPO, "sd_files", "themes", "Cyberpunk", "140px", "Cyberpunk.json")

IMG_EXT = (".png", ".jpg", ".jpeg", ".gif", ".bmp")
SND_EXT = (".wav",)
ASSET_EXT = IMG_EXT + SND_EXT

# Keys that reference asset files (resolved relative to the JSON dir).
ASSET_KEYS = {
    "wifi", "ble", "ethernet", "rf", "rfid", "fm", "ir", "files", "gps", "nrf",
    "interpreter", "clock", "others", "connect", "config", "lora", "wire",
    "boot_img", "boot_sound",
}
# Keys this theme is contracted to set (the approved Cyberpunk design).
REQUIRED = {
    "wifi", "ble", "rf", "rfid", "fm", "ir", "files", "gps", "nrf",
    "interpreter", "clock", "others", "connect", "config",
    "priColor", "secColor", "bgColor", "border", "label",
    "boot_img", "boot_sound",
    "ledBright", "ledColor", "ledEffect", "ledEffectSpeed", "ledEffectDirection",
}
HEX565 = re.compile(r"^[0-9A-Fa-f]{1,4}$")   # strtoul base-16, RGB565 fits in 4 digits
HEXRGB = re.compile(r"^[0-9A-Fa-f]{1,6}$")   # LED color, plain hex RGB


def parser_keys(cpp_path):
    """Extract every JSON key the firmware parser reads, straight from theme.cpp."""
    src = open(cpp_path, encoding="utf-8").read()
    keys = set(re.findall(r'_th\["([A-Za-z_]+)"\]', src))          # config / led keys
    keys |= set(re.findall(r'\{"([A-Za-z_]+)",\s*&theme', src))    # ThemeEntry asset keys
    return keys


def main():
    jpath = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_JSON
    jdir = os.path.dirname(jpath)

    # (a) JSON parses
    with open(jpath, encoding="utf-8") as f:
        th = json.load(f)
    assert isinstance(th, dict), "theme JSON must be an object"

    pk = parser_keys(THEME_CPP)
    assert pk, "could not extract any parser keys from theme.cpp (path/pattern drift?)"

    # (b) required keys present; no JSON key the parser ignores
    missing = REQUIRED - set(th)
    assert not missing, f"missing required theme keys: {sorted(missing)}"
    assert REQUIRED <= pk, f"required keys the parser does not read: {sorted(REQUIRED - pk)}"
    dead = set(th) - pk
    assert not dead, f"JSON keys the firmware parser ignores (typo?): {sorted(dead)}"

    # (c) colors
    for k, rx in (("priColor", HEX565), ("secColor", HEX565), ("bgColor", HEX565),
                  ("ledColor", HEXRGB)):
        assert rx.match(str(th[k])), f"{k}={th[k]!r} is not valid hex"
    for k in ("border", "label"):
        assert th[k] in (0, 1), f"{k} must be 0 or 1, got {th[k]!r}"

    # (d) referenced assets exist, supported ext, non-zero
    for k in ASSET_KEYS & set(th):
        fn = th[k]
        p = os.path.join(jdir, fn)
        assert os.path.splitext(fn)[1].lower() in ASSET_EXT, f"{k}: unsupported extension {fn!r}"
        assert os.path.isfile(p), f"{k}: asset not found: {fn}"
        assert os.path.getsize(p) > 0, f"{k}: asset is empty: {fn}"

    n_assets = len(ASSET_KEYS & set(th))
    print(f"OK  {os.path.relpath(jpath, REPO)}: {len(th)} keys, {n_assets} assets, all checks passed")


if __name__ == "__main__":
    main()
