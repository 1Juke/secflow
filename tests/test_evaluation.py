from evaluation.evaluate import score


def test_score_perfect():
    assert score(["a", "b"], ["a", "b"]) == (2, 0, 0)


def test_score_counts_false_positive():
    assert score(["a"], ["a", "x"]) == (1, 1, 0)


def test_score_counts_false_negative():
    assert score(["a", "b"], []) == (0, 0, 2)
