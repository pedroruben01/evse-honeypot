import os
import pathlib

import pytest

from evse_bridge.mapping import Mapping

BRIDGE = pathlib.Path(__file__).resolve().parents[1]
REPO = BRIDGE.parent
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"


@pytest.fixture(scope="session")
def mapping() -> Mapping:
    return Mapping.load(os.fspath(BRIDGE / "mapping.yml"))
