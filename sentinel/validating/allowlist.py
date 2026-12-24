"""
Who may be paid: an allowlist of miner hotkeys.

`--burn` alone cannot say "burn 97%, pay the other 3% only to these miners".
It splits whatever is not burned across every serving miner by score, so
anyone who did not qualify would share the 3% too. With an
allowlist on, a miner whose hotkey is not listed keeps being scored, and still
counts in the correctness vote, but its weight is dropped before the burn split,
so it gets exactly 0. If no listed miner earns anything that round, the
unreleased share goes to the burn uid with the rest: nothing leaks to anyone
else.

Hotkeys, not uids, because uids are reused when a miner deregisters and someone
new registers into the slot. A listed hotkey that re-registers under another uid
stays paid; a stranger who lands on a listed miner's old uid does not.

The file is read again every round, so adding or removing a miner needs no
restart. Format, one hotkey per line:

    # qualified, round 2
    5Cr5KECvuR7vTFPeRdromhtBBb1qqYd7n7fxrLnuBh4P3NeG   zenith_power_ro

Everything after the first space or a `#` is a comment, and blank lines are
ignored, so a line can carry the miner's name next to the key.
"""

from __future__ import annotations

import logging
import pathlib
from typing import Iterable, Mapping, Optional

logger = logging.getLogger("sentinel.validating.allowlist")

_BASE58 = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")


def looks_like_ss58(value: str) -> bool:
    """A cheap shape check: base58, generic-substrate length, `5` prefix.

    Not a checksum verification. Its job is to catch a pasted name, a uid or a
    truncated key before it silently pays nobody.
    """
    return 46 <= len(value) <= 48 and value.startswith("5") and set(value) <= _BASE58


def parse_hotkeys(text: str, *, source: str = "allowlist") -> frozenset[str]:
    """Hotkeys from the file format above. A malformed entry is an error."""
    keys: set[str] = set()
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        key = line.split()[0]
        if not looks_like_ss58(key):
            raise ValueError(f"{source}:{n}: not an SS58 hotkey: {key!r}")
        keys.add(key)
    return frozenset(keys)


class RewardAllowlist:
    """The hotkeys that may be paid this round: flags plus an optional file.

    A file that cannot be read or parsed at startup is fatal, so a typo in the
    path cannot quietly turn the allowlist off. Later, a bad edit keeps the last
    good list and logs an error, which is safe either way: the previous list
    pays only miners that were already qualified.
    """

    def __init__(self, hotkeys: Iterable[str] = (), path: Optional[str | pathlib.Path] = None):
        self.static = frozenset(hotkeys)
        self.path = pathlib.Path(path).expanduser() if path else None
        self._from_file: frozenset[str] = frozenset()
        if self.path is not None:
            self._from_file = self._read()
        if not self.current():
            logger.warning("reward allowlist is empty: every unburned share will be burned too")

    def _read(self) -> frozenset[str]:
        assert self.path is not None
        return parse_hotkeys(self.path.read_text(), source=str(self.path))

    def current(self) -> frozenset[str]:
        if self.path is not None:
            try:
                self._from_file = self._read()
            except (OSError, ValueError) as exc:
                logger.error("reward allowlist %s unreadable, keeping the last good list: %s",
                             self.path, exc)
        return self.static | self._from_file


def pay_only_listed(
    miner_weights: Mapping[int, float], hotkey_of: Mapping[int, str], allowed: frozenset[str]
) -> dict[int, float]:
    """Keep the weight of uids whose hotkey is allowed; everyone else drops out.

    A uid with no known hotkey is dropped as well: being unable to say who it is
    is not a reason to pay it.
    """
    return {uid: w for uid, w in miner_weights.items() if hotkey_of.get(uid) in allowed}
