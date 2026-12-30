"""Recognize a license by its whole text, not by its name.

The same file is in chronolog and in chronolog-releases. Keep both the same.
"""

import hashlib
import re

# SHA-256 of `wording(text)`. Each one was read and allows use in a private app that is
# given away or sold, as long as the license text comes with it. Before you add one, read
# the whole text. GPL, AGPL and LGPL texts, and ones that forbid commercial use, don't belong here.
KNOWN = {
    "0cf21bdfd1964a97a8615e128534845826afbc887edc95aa5c925cbf64386b5c": "MIT",
    "281a1509cd584e559c2edbb05311268ebb10f917641eba2f7937061595e311b0": "BSD-3-Clause",
    # With and without the appendix on how to use it.
    "e87dea5078ce2faaea46d3475af18d30a5c0ac0f09425b60b3e0c6569f72f8d2": "Apache-2.0",
    "37599287c15c2f2ec060c3c3b55bdf69e3bc7a8aeeb9cd57e18800088789538a": "Apache-2.0",
}


def wording(text):
    """The words of a license, without its title and who wrote the library.

    Any other difference, such as an extra condition, gives another result.
    """
    lines = [
        line
        for line in text.splitlines()
        if not re.match(r"\s*(copyright\b(?! (notice|holder|owner))|\(c\)|all rights reserved)", line, re.I)
        or re.search(r"licen[sc]|permi|condition|must|may ", line, re.I)
    ]
    words = " ".join(re.findall(r"[a-z0-9]+", "\n".join(lines).lower()))
    words = re.sub(r"^(the )?mit license (?=permission is)", "", words)
    return re.sub(r"name of google (inc|llc) nor", "name of the owner nor", words)


def fingerprint(text):
    return hashlib.sha256(wording(text).encode()).hexdigest()


def recognize(text):
    """The name of a known license, or None if someone has to read it first."""
    return KNOWN.get(fingerprint(text))
