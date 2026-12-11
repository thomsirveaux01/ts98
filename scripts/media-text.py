#!/usr/bin/env python3
"""media-text.py — render a repo markdown/markdown-ish notice into the plain
ASCII, CRLF text file that goes on the install media.

WHY. The media is read on Windows 98: Notepad of that era does not understand
UTF-8, and the guest's code page turns a typographic dash into mojibake. So
THIRDPTY.TXT is a *rendering* of THIRD-PARTY.md, not a copy, and this is the
only thing allowed to produce it.

The previous rendering was done ad hoc and lost information: "docs/19 §14" came
out as "docs/19 ?14" and an arrow became "?". A reader on the guest could not
tell whether "?" was a section mark, a corrupted word, or damage. Mapping every
non-ASCII character explicitly, and refusing to emit anything unmapped, is the
fix: if someone writes a character this script does not know, it fails and says
which one, instead of shipping a question mark.

USAGE:  python3 scripts/media-text.py THIRD-PARTY.md > ../deploy98/THIRDPTY.TXT
        python3 scripts/media-text.py --check THIRD-PARTY.md ../deploy98/THIRDPTY.TXT
"""
import sys

# Explicit, total mapping. Anything outside this table is an error, not a "?".
FOLD = {
    "\u2014": "--",    # em dash
    "\u2015": "--",    # horizontal bar
    "\u2013": "-",     # en dash
    "\u2212": "-",     # minus sign
    "\u2018": "'",     # left single quote
    "\u2019": "'",     # right single quote
    "\u201c": '"',     # left double quote
    "\u201d": '"',     # right double quote
    "\u2026": "...",   # ellipsis
    "\u00a0": " ",     # nbsp
    "\u2192": "->",    # right arrow
    "\u2190": "<-",    # left arrow
    "\u00a7": "sec. ",  # section sign: "docs/20 §11" -> "docs/20 sec. 11"
}


def render(text):
    out = []
    bad = {}
    for ch in text:
        if ord(ch) < 128:
            out.append(ch)
        elif ch in FOLD:
            out.append(FOLD[ch])
        else:
            bad[ch] = bad.get(ch, 0) + 1
            out.append(ch)  # keep it so the count below is honest
    if bad:
        names = ", ".join("U+%04X x%d" % (ord(c), n) for c, n in sorted(bad.items()))
        sys.stderr.write(
            "media-text: no ASCII mapping for %s\n"
            "Add it to FOLD in scripts/media-text.py -- do NOT let it ship as '?'.\n" % names)
        return None
    t = "".join(out)
    t = t.replace("\r\n", "\n")
    return t.replace("\n", "\r\n")


def main():
    args = sys.argv[1:]
    if args and args[0] == "--check":
        src, want = args[1], args[2]
        got = render(open(src, encoding="utf-8").read())
        if got is None:
            return 1
        have = open(want, "rb").read().decode("latin1").replace("\r\n", "\n")
        if have == got.replace("\r\n", "\n"):
            print("media-text: %s is current" % want)
            return 0
        sys.stderr.write("media-text: %s is STALE -- regenerate from %s\n" % (want, src))
        return 1
    src = args[0]
    got = render(open(src, encoding="utf-8").read())
    if got is None:
        return 1
    sys.stdout.buffer.write(got.encode("ascii"))
    return 0


sys.exit(main())
