from dataclasses import asdict
import json
import unittest

from core.analysis.nist_risk import Judgment, Level, Observation, ObservationKind, assess_nist_risk
from core.models import Candidate, Finding


def lookalike() -> Finding:
    candidate = Candidate("acme-test.example", "acme-test.example", "acme-test.example", "test", "test")
    return Finding("acme.example", candidate, None, (), similarity_pct=99)


class NistRiskTests(unittest.TestCase):
    def test_benign_lookalike_monitors_despite_high_similarity(self):
        result = assess_nist_risk(
            lookalike(),
            observations=(Observation(ObservationKind.BENIGN_USE, "fixture owner review", "Approved demo"),),
            conditional_harm=Judgment(Level.LOW, "Restricted audience"),
            potential_impact=Judgment(Level.LOW, "No sensitive workflow in scenario"),
        )
        self.assertEqual((result.likelihood.level, result.risk.level), (Level.LOW, Level.LOW))
        self.assertEqual(result.priority, "monitor")

    def test_suspicious_unverified_candidate_keeps_missing_inputs_unknown(self):
        finding = lookalike()
        blank = assess_nist_risk(finding)
        self.assertEqual(blank.initiation.level, Level.UNKNOWN)
        self.assertEqual(blank.evidence_confidence.level, Level.LOW)
        result = assess_nist_risk(
            finding,
            observations=(Observation(ObservationKind.SUSPICIOUS_ACTIVITY, "fixture DOM review",
                                      "Brand imitation requests credentials. Destination unverified."),),
        )
        self.assertEqual(result.initiation.level, Level.MODERATE)
        self.assertEqual(result.potential_impact.level, Level.UNKNOWN)
        self.assertEqual(result.likelihood.level, Level.UNKNOWN)
        self.assertEqual(result.risk.level, Level.UNKNOWN)
        self.assertEqual(result.priority, "review")
        self.assertEqual(len(result.uncertainties), 3)

    def test_corroborated_malicious_fixture_is_urgent_and_reproducible(self):
        inputs = {
            "observations": (
                Observation(ObservationKind.HARMFUL_ACTIVITY, "fixture incident review",
                            "Analyst verified impersonation and credential collection."),
                Observation(ObservationKind.HARMFUL_ACTIVITY, "fixture response team",
                            "Independent evidence confirmed the credential collection."),
            ),
            "conditional_harm": Judgment(Level.HIGH, "Customers can reach the page with reusable credentials."),
            "potential_impact": Judgment(Level.HIGH, "Account takeover could expose customer data."),
        }
        result = assess_nist_risk(lookalike(), **inputs)
        self.assertEqual(result.likelihood.level, Level.HIGH)
        self.assertEqual(result.potential_impact.level, Level.HIGH)
        self.assertEqual(result.evidence_confidence.level, Level.HIGH)
        self.assertEqual(result.priority, "urgent")
        self.assertEqual(json.loads(json.dumps(asdict(result)))["risk"]["level"], "high")
        self.assertEqual(result, assess_nist_risk(lookalike(), **inputs))

    def test_conflicting_observations_require_review(self):
        result = assess_nist_risk(
            lookalike(),
            observations=(
                Observation(ObservationKind.BENIGN_USE, "fixture owner", "Approved service"),
                Observation(ObservationKind.HARMFUL_ACTIVITY, "fixture review", "Reported collection"),
            ),
            conditional_harm=Judgment(Level.HIGH, "Exposed workflow"),
            potential_impact=Judgment(Level.HIGH, "Account takeover"),
        )
        self.assertEqual(result.evidence_confidence.level, Level.LOW)
        self.assertEqual(result.risk.level, Level.UNKNOWN)
        self.assertEqual(result.priority, "review")

    def test_duplicate_sources_do_not_raise_confidence(self):
        result = assess_nist_risk(
            lookalike(),
            observations=tuple(
                Observation(ObservationKind.HARMFUL_ACTIVITY, source, "Same reviewed report")
                for source in ("Fixture provider", " fixture provider ")
            ),
            conditional_harm=Judgment(Level.LOW, "Effective safeguards"),
            potential_impact=Judgment(Level.HIGH, "Sensitive accounts affected if harm occurs"),
        )
        self.assertEqual(result.evidence_confidence.level, Level.MODERATE)
        self.assertEqual(result.likelihood.level, Level.LOW)
        self.assertEqual(result.risk.level, Level.MODERATE)
        self.assertEqual(result.priority, "investigate")
