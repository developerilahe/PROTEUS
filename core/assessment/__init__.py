"""DIE-10 unified, evidence-backed assessment foundation.

Pure, deterministic and offline. This package separates brand relevance,
threat, evidence confidence, investigation priority and business impact;
it never collapses them into a single score and never presents a calibrated
weight, probability or AI-generated conclusion.
"""
from __future__ import annotations

from .contract import (
    ASSESSMENT_POLICY_VERSION,
    CALIBRATION_STATUS,
    FORBIDDEN_INFERENCES,
    SIGNAL_SEMANTICS,
    BusinessImpact,
    BrandRelevance,
    EvidenceConfidence,
    InvestigationPriority,
    ThreatAssessment,
    UnifiedAssessment,
)
from .correlation import CorrelationGroup, group_observations
from .eligibility import (
    EVIDENCE_USES,
    EligibilityDecision,
    EvidenceEligibilityGate,
    EvidenceUse,
)
from .engine import UnifiedAssessmentEngine
from .policy import (
    POLICY_RULES,
    POLICY_VERSION,
    AssessmentPolicy,
)

__all__ = [
    "ASSESSMENT_POLICY_VERSION",
    "CALIBRATION_STATUS",
    "FORBIDDEN_INFERENCES",
    "SIGNAL_SEMANTICS",
    "BrandRelevance",
    "ThreatAssessment",
    "EvidenceConfidence",
    "InvestigationPriority",
    "BusinessImpact",
    "UnifiedAssessment",
    "EvidenceUse",
    "EVIDENCE_USES",
    "EligibilityDecision",
    "EvidenceEligibilityGate",
    "CorrelationGroup",
    "group_observations",
    "POLICY_VERSION",
    "POLICY_RULES",
    "AssessmentPolicy",
    "UnifiedAssessmentEngine",
]
