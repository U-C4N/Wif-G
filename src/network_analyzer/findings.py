"""Common result type for diagnostics."""
from dataclasses import dataclass

OK = 'ok'
INFO = 'info'
WARNING = 'warning'
CRITICAL = 'critical'

SEVERITY_ORDER = {CRITICAL: 0, WARNING: 1, INFO: 2, OK: 3}


@dataclass
class Finding:
    area: str
    severity: str
    title: str
    detail: str = ''
    fix: str = ''

    @property
    def is_problem(self) -> bool:
        return self.severity in (WARNING, CRITICAL)
