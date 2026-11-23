"""A Decision used as a boolean warns, because it is truthy even when it denies."""

import warnings

import pytest

from access_gate import Decision


def test_boolean_use_warns_at_the_callers_line_and_keeps_the_1x_result():
    denial = Decision.deny("not allowed")

    with pytest.warns(FutureWarning, match=r"test decision\.allowed") as record:
        result = bool(denial)

    assert result is True
    assert len(record) == 1
    assert record[0].filename == __file__


def test_if_statement_on_a_denial_warns():
    granted = False
    with pytest.warns(FutureWarning, match="AccessGate 2.0 will raise TypeError"):
        if Decision.deny("not allowed"):
            granted = True
    assert granted is True


def test_allowed_and_identity_checks_do_not_warn():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        denial = Decision.deny("not allowed")
        assert denial.allowed is False
        assert denial is not None
        assert Decision.allow("permitted").allowed is True
        assert denial.to_dict()["effect"] == "deny"
