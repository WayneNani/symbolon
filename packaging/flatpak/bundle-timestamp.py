"""Sets the timestamp of a Flatpak bundle to SOURCE_DATE_EPOCH (OI-162, packaging/flatpak/build.sh).

flatpak build-bundle writes the bundle as an OSTree static delta superblock, a GVariant whose second field is the
creation time (big endian) taken from the clock; it is the only part of the bundle that differs between two builds
of the same OSTree commit. This script parses the bundle, replaces that field with SOURCE_DATE_EPOCH and serialises
it again. It refuses anything else: the bundle must be a superblock in normal form whose unchanged serialisation is
byte-identical to the file, and the result may differ from the input in those eight bytes only.

Usage (inside the flatpak-github-actions image; its PyGObject comes from PYTHONPATH, so -P rather than -I):
  python3 -P bundle-timestamp.py BUNDLE
"""

import os
import sys

import gi

gi.require_version("GLib", "2.0")
from gi.repository import GLib  # noqa: E402

# OSTREE_STATIC_DELTA_SUPERBLOCK_FORMAT: metadata, timestamp, from, to, commit, signatures, parts, fallbacks.
SUPERBLOCK = "(a{sv}tayay(a{sv}aya(say)sstayay)aya(uayttay)a(yaytt))"
TIMESTAMP = 1


def fail(msg):
    print("bundle-timestamp: " + msg, file=sys.stderr)
    sys.exit(1)


def main():
    if len(sys.argv) != 2:
        fail("usage: bundle-timestamp.py BUNDLE")
    path = sys.argv[1]
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
    if not epoch.isdigit():
        fail("SOURCE_DATE_EPOCH must be set (seconds)")
    with open(path, "rb") as f:
        data = f.read()
    sb = GLib.Variant.new_from_bytes(GLib.VariantType.new(SUPERBLOCK), GLib.Bytes.new(data), False)
    if not sb.is_normal_form():
        fail(path + " is not a static delta superblock in normal form")
    fields = [sb.get_child_value(i) for i in range(sb.n_children())]
    if bytes(GLib.Variant.new_tuple(*fields).get_data_as_bytes().get_data()) != data:
        fail(path + " does not serialise back to itself")
    # The field holds GUINT64_TO_BE(seconds) as a native "t": store the big-endian bytes of the epoch.
    fields[TIMESTAMP] = GLib.Variant("t", int.from_bytes(int(epoch).to_bytes(8, "big"), sys.byteorder))
    out = bytes(GLib.Variant.new_tuple(*fields).get_data_as_bytes().get_data())
    changed = [i for i in range(len(data)) if i >= len(out) or out[i] != data[i]]
    if len(out) != len(data) or (changed and changed[-1] - changed[0] >= 8):
        fail("more than the timestamp would change")
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(out)
    os.replace(tmp, path)


if __name__ == "__main__":
    main()
