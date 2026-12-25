"""When a value that moves around its limit is a problem, and when it is over.

Memory and disks (resources.py) and the heat of a graphics card (gpu.py) use it, so that
one peak sends nothing and a value that sits at the limit sends one message.
"""

from __future__ import annotations

from dataclasses import dataclass

CLEAR_AFTER_S = 600.0  # below the limit for this long ends a problem


@dataclass
class Held:
    """One value against its limit, over several readings."""

    above_since: float | None = None
    below_since: float | None = None
    last: float | None = None

    def look(
        self, *, above: bool, clear: bool, at: float, wait_s: float, most_apart: float
    ) -> bool | None:
        """True: a problem. False: no problem, or it is over. None: this reading does not say,
        so what is open stays open and what is closed stays closed."""
        # Readings far apart (the computer slept, the check hung) say nothing about between.
        if self.last is not None and at - self.last > most_apart:
            self.above_since = self.below_since = None
        self.last = at
        if above:
            self.below_since = None
            if self.above_since is None:
                self.above_since = at
            return True if at - self.above_since >= wait_s else None
        self.above_since = None
        if self.below_since is None:
            self.below_since = at
        return False if clear or at - self.below_since >= CLEAR_AFTER_S else None
