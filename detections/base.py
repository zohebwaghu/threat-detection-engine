from abc import ABC, abstractmethod
from typing import Optional

from alerts.alert_schema import Alert


class BaseDetection(ABC):
    name: str = ""
    severity: str = "medium"

    @abstractmethod
    def process(self, event: dict) -> Optional[Alert]:
        """Return an Alert if the event triggers this rule, else None."""

    def reset(self) -> None:
        """Clear any in-memory state (called between test cases)."""
