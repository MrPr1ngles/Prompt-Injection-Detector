import importlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent.parent


@pytest.fixture
def ml_detector(monkeypatch):
    """Загружает ml/detector с замоканным openai-клиентом."""
    ml_path = str(ROOT / "services" / "ml")
    sys.path.insert(0, ml_path)
    for mod in ("config", "schemas", "detector"):
        sys.modules.pop(mod, None)

    import detector as det
    yield det

    for mod in ("config", "schemas", "detector"):
        sys.modules.pop(mod, None)
    if ml_path in sys.path:
        sys.path.remove(ml_path)


@pytest.fixture
def detection_mod():
    """Путь к detection-сервису для тестов схем и rate limiter."""
    det_path = str(ROOT / "services" / "detection")
    sys.path.insert(0, det_path)
    for mod in ("config", "detection_schemas", "rate_limiter", "auth"):
        sys.modules.pop(mod, None)
    yield
    for mod in ("config", "detection_schemas", "rate_limiter", "auth"):
        sys.modules.pop(mod, None)
    if det_path in sys.path:
        sys.path.remove(det_path)