"""Read explicitly selected retained observations; no benchmark data access."""
import json
from pathlib import Path
from .retention import retained_json

from experiments.discovery.contracts import (
    DiscoveryObservation, DiscoveryOrigin, Freshness, ObservationType, Provenance, CollectionOutcome,
)


def load_observations(path: Path) -> list[DiscoveryObservation]:
    values = retained_json(path)
    result = []
    for value in values:
        for key, enum in (("origin", DiscoveryOrigin), ("freshness", Freshness),
                          ("observation_type", ObservationType), ("provenance", Provenance),
                          ("outcome", CollectionOutcome)):
            value[key] = enum(value[key])
        result.append(DiscoveryObservation(**value))
    return result
