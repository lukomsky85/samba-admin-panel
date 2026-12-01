"""Поздняя привязка к composition root для обратной совместимости."""
import sys


def __getattr__(name):
    return getattr(sys.modules["app"], name)
