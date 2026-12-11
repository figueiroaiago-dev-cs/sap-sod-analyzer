import dataclasses

import pytest

from sod_analyzer.models import RISK_ORDER, InputError, User


def test_risk_order_ranks_critical_first():
    assert sorted(RISK_ORDER, key=RISK_ORDER.get) == ["critical", "high", "medium"]


def test_models_are_immutable():
    user = User("U001", "Ana", "FINANCE", "Analyst", "active")
    with pytest.raises(dataclasses.FrozenInstanceError):
        user.department = "IT"


def test_input_error_is_exception():
    assert issubclass(InputError, Exception)
