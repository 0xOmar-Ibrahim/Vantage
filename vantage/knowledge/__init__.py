"""Vantage's native vulnerability knowledge.

This is Vantage's OWN re-expression of hunting methodology as data — not an
external plugin or skill bundle. `techniques.yml` drives which vulnerability
classes the ranker routes an asset to, and later which detectors the hunt phase
runs. Editing the YAML tunes the tool; no code change is required.
"""

from .loader import DEFAULT_TECHNIQUES_PATH, KnowledgeError, default_techniques, load_techniques
from .models import Signals, Technique

__all__ = [
    "DEFAULT_TECHNIQUES_PATH",
    "KnowledgeError",
    "Signals",
    "Technique",
    "default_techniques",
    "load_techniques",
]
