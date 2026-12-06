"""Quality gate on held-out seeds (different from the demo seeds)."""
import pytest
from voiceaudit.evaluate import evaluate


@pytest.mark.parametrize("seed", [901, 902])
def test_standard_detection_quality(seed):
    r = evaluate(3000, seed, adversarial=False)
    assert r["MICRO"]["precision"] >= 0.99 and r["MICRO"]["recall"] >= 0.99
    for rule, x in r.items():
        if rule.startswith("R"):
            assert x["fp"] == 0, (rule, x)


@pytest.mark.parametrize("seed", [903, 904])
def test_adversarial_obfuscation_detection_quality(seed):
    r = evaluate(3000, seed, adversarial=True)
    assert r["MICRO"]["precision"] >= 0.99 and r["MICRO"]["recall"] >= 0.98


def test_regression_alert_fires_only_for_the_degraded_version():
    r = evaluate(6000, 905, False)
    alerted = {(a["version"], a["rule"]) for a in r["_alerts"]}
    assert alerted and all(v == "v2.1-canary" for v, _ in alerted)
