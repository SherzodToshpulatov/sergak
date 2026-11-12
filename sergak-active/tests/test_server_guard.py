"""Server qo'riqlashi HAQIQIY plagin bilan: yadro + sergak-api + sergak-active
birga o'rnatilgan bir martalik muhit (CI: guard job). Bu yetkaziladigan image
emas — faqat rad etishning isboti. sergak-api o'rnatilmagan bo'lsa o'tkaziladi."""
import asyncio

import pytest

pytest.importorskip("sergak_api")

from fastapi.testclient import TestClient  # noqa: E402

from sergak.engine import PolicyViolation  # noqa: E402
from sergak_api import passive, worker  # noqa: E402
from sergak_api.app import create_app  # noqa: E402
from sergak_api.cli import main  # noqa: E402
from sergak_api.config import Settings  # noqa: E402
from sergak_api.queue import MemoryQueue  # noqa: E402


def test_assert_passive_refuses():
    with pytest.raises(PolicyViolation, match="a0_1_header_consistency"):
        passive.assert_passive()


def test_check_image_fails(capsys):
    problems = passive.check_image()
    assert any("sergak_active import qilinadi" in p for p in problems)
    assert any("plaginlari o'rnatilgan" in p and "sergak_active.checks" in p for p in problems)
    assert any("passivlik tekshiruvi" in p for p in problems)
    assert main(["check-image"]) == 1
    assert "XATO" in capsys.readouterr().err


def test_api_refuses_to_start():
    app = create_app(Settings(database_url="sqlite://", ip_hash_key="k"), None, MemoryQueue())
    with pytest.raises(PolicyViolation):
        with TestClient(app):
            pass


def test_worker_refuses_to_start():
    with pytest.raises(PolicyViolation):
        asyncio.run(worker.startup({}))
