from app.game.ai_opponent import LEVELS, RED_ACTIONS, RED_NODE
from app.game.kb import RULE_KB, RULE_TITLES_RU, VULN_KB
from app.lab.detection import RULES
from app.lab.scenarios import CATALOG


def test_kb_covers_every_vulnerability_and_rule():
    assert set(VULN_KB) == set(CATALOG)
    assert set(RULE_KB) == set(RULES) == set(RULE_TITLES_RU)
    for v in VULN_KB.values():
        assert v["fix"] and v["red_hint"] and v["blue_hint"]


def test_ai_levels_get_stronger():
    order = ["beginner", "intermediate", "advanced", "expert"]
    assert list(LEVELS) == order
    mistakes = [LEVELS[l]["mistake"] for l in order]
    delays = [LEVELS[l]["delay"][0] for l in order]
    assert mistakes == sorted(mistakes, reverse=True) and delays == sorted(delays, reverse=True)
    assert LEVELS["beginner"]["hints"] and not LEVELS["expert"]["hints"]
    assert LEVELS["expert"]["parallel"] >= 3 and LEVELS["advanced"]["adapt"]


def test_ai_red_actions_only_target_lab_nodes():
    assert set(RED_ACTIONS) == set(RED_NODE)
    assert set(RED_NODE.values()) <= {"web-01", "db-01", "test-01"}
