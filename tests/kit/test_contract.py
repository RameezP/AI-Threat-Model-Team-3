"""The contract must hold on every commit — run with `pytest`."""

from contract.check_contract import main


def test_contract_passes():
    assert main() == 0
