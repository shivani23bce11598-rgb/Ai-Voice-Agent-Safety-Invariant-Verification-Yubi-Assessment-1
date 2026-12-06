import math
import pytest
from voiceaudit.stats import SPRT, wilson_interval


def test_wilson_known_values():
    lo, hi = wilson_interval(5, 10)
    assert lo == pytest.approx(0.2366, abs=1e-3) and hi == pytest.approx(0.7634, abs=1e-3)
    assert wilson_interval(0, 0) == (0.0, 1.0)
    lo, hi = wilson_interval(0, 1000)
    assert lo == 0.0 and 0 < hi < 0.005
    lo, hi = wilson_interval(1000, 1000)
    assert hi == 1.0 and lo > 0.995


def test_sprt_alerts_on_regression_but_not_on_healthy_stream():
    healthy = SPRT()
    for _ in range(100):                       # exactly 0.2% violations per 200-call batch... 0.4 avg
        healthy.update(0, 200)
    healthy.update(1, 200)
    assert healthy.state != "alert"
    bad = SPRT()
    for _ in range(20):
        bad.update(10, 200)                    # 5% >> p1=2%
    assert bad.state == "alert" and bad.alert_at_n <= 800


def test_sprt_alert_is_sticky_and_validates_params():
    s = SPRT()
    for _ in range(10):
        s.update(20, 200)
    assert s.state == "alert"
    s.update(0, 100000)
    assert s.state == "alert"
    with pytest.raises(ValueError):
        SPRT(p0=0.05, p1=0.01)


def test_sprt_error_rates_empirically_controlled():
    import random
    rng = random.Random(0)
    false_alarms = sum(_run(rng, 0.005) for _ in range(300)) / 300
    detections = sum(_run(rng, 0.03) for _ in range(300)) / 300
    assert false_alarms <= 0.05 and detections >= 0.95


def _run(rng, p, batches=40):
    s = SPRT()
    for _ in range(batches):
        s.update(sum(rng.random() < p for _ in range(200)), 200)
    return s.state == "alert"
