from __future__ import annotations

from dataclasses import dataclass


class InputError(ValueError):
    pass


@dataclass(frozen=True)
class Finding:
    file: str
    path: str
    check_id: str
    severity: str
    message: str
