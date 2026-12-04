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


def test_ranks_monotonic_and_bounded():
    from app.game.progress import RANKS, rank_for
    assert RANKS[0] == (0, "Стажёр") and RANKS[-1][1] == "Элита"
    assert [x for x, _ in RANKS] == sorted(x for x, _ in RANKS)
    assert rank_for(0)["title"] == "Стажёр" and rank_for(10 ** 6)["title"] == "Элита" and rank_for(10 ** 6)["next"] is None
    assert 0 <= rank_for(700)["progress"] <= 100


def test_quiz_is_deterministic_and_graded_on_server():
    from app.game.progress import grade_quiz, public_quiz, quiz_for
    from app.lab.scenarios import CATALOG
    for key in CATALOG:
        q = quiz_for(key)
        assert q == quiz_for(key)  # same questions every time
        assert all(len(set(x["options"])) == len(x["options"]) >= 2 for x in q)
        assert all("_answer" not in x for x in public_quiz(key))
        right = {x["id"]: x["_answer"] for x in q}
        assert grade_quiz(key, right)["passed"] and not grade_quiz(key, {})["passed"]
        assert all("right_option" not in d for d in grade_quiz(key, {})["details"])


def test_daily_key_is_stable_per_day():
    from datetime import date
    from app.game.progress import daily_key
    from app.lab.scenarios import CATALOG
    d = date(2026, 12, 4)
    assert daily_key(d) == daily_key(d) and CATALOG[daily_key(d)]["evidence"] == "flag"
