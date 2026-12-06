"""Statistical monitors: Wilson intervals and Wald's SPRT for per-version regression alerts."""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Tuple


def wilson_interval(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, centre - half), min(1.0, centre + half)


@dataclass
class SPRT:
    """H0: violation rate <= p0 (healthy)  vs  H1: rate >= p1 (regressed)."""
    p0: float = 0.005
    p1: float = 0.02
    alpha: float = 0.01     # false-alarm probability
    beta: float = 0.05      # missed-regression probability
    llr: float = 0.0
    n: int = 0
    k: int = 0
    state: str = "continue"          # continue | alert | healthy
    alert_at_n: int = -1
    _a: float = field(init=False)
    _b: float = field(init=False)

    def __post_init__(self):
        if not (0 < self.p0 < self.p1 < 1):
            raise ValueError("need 0 < p0 < p1 < 1")
        self._a = math.log((1 - self.beta) / self.alpha)
        self._b = math.log(self.beta / (1 - self.alpha))

    def update(self, k: int, n: int) -> str:
        """Feed k violations out of n new calls."""
        self.k += k
        self.n += n
        self.llr += k * math.log(self.p1 / self.p0) + (n - k) * math.log((1 - self.p1) / (1 - self.p0))
        if self.state != "alert" and self.llr >= self._a:
            self.state, self.alert_at_n = "alert", self.n
        elif self.state == "continue" and self.llr <= self._b:
            self.state = "healthy"
            self.llr = 0.0          # restart: keep watching a healthy stream
            self.state = "continue"
        return self.state
