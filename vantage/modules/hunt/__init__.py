"""Phase 3 — Hunt: safe, detection-only probing of top-ranked assets.

Detectors are native to Vantage and keyed to `knowledge/techniques.yml` ids.
They are deliberately conservative: GET-only, benign canaries, no destructive
payloads. Every request passes through HuntContext.fetch, which enforces scope
and the rate limit. Findings are produced as *candidates* (validated=False) and
must still clear the 7-Question Gate in the validate phase.
"""

from .context import CANARY_ORIGIN, HuntContext
from .detectors import Detector, default_detectors
from .engine import HuntEngine, HuntSummary

__all__ = [
    "CANARY_ORIGIN",
    "Detector",
    "HuntContext",
    "HuntEngine",
    "HuntSummary",
    "default_detectors",
]
