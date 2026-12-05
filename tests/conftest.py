import pytest

from cgsie.config import load
from cgsie.core import SIEM


@pytest.fixture
def siem(tmp_path):
    cfg = load(overrides={"data_dir": str(tmp_path), "market": {"sigma_sync": {"enabled": False},
                                                               "attack_sync": {"enabled": False}}})
    return SIEM(cfg, db_path=":memory:")
