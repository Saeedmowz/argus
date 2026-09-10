"""Base class all detectors implement."""

from abc import ABC, abstractmethod
from typing import Optional

from ..models import Alert, PacketEvent


class Detector(ABC):
    name: str = "base"

    @abstractmethod
    def process(self, event: PacketEvent) -> Optional[Alert]:
        """Inspect a single packet event. Return an Alert if this event
        (combined with recent history the detector tracks internally)
        indicates suspicious activity, otherwise None.
        """
        raise NotImplementedError
