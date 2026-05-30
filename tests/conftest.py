import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent


def pytest_configure(config):
    # очищаем возможные дубликаты
    for p in (
        str(ROOT / "services" / "detection"),
        str(ROOT / "services" / "ml"),
    ):
        while p in sys.path:
            sys.path.remove(p)