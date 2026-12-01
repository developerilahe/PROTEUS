
"""Offline unit tests for the Mail Shield SPF parser."""

import unittest

from core.mail_security.spf import (
    SPFParseError,
    parse_spf,
    select_spf_records,
)
from unittest.mock import Mock

from core.enrichment.models import LookupStatus

from core.mail_security.models import MailEvidence

from core.mail_security.spf import (
    SPFAnalysisStatus,
    analyze_spf_dependencies,
)
from core.mail_security.spf import assess_spf

from core.mail_security.models import (
    AssessmentStatus,
    ConfigurationStatus,
    Severity,
    Confidence,
)
class SPFParserTests(unittest.TestCase):

    def test_restrictive_policy(self):
        policy = parse_spf("v=spf1 -all")
        self.assertEqual(policy.all_qualifier, "-")

    def test_softfail_policy(self):
        policy = parse_spf("v=spf1 mx ~all")
        self.assertEqual(policy.all_qualifier, "~")

    def test_neutral_policy(self):
        policy = parse_spf("v=spf1 ?all")
        self.assertEqual(policy.all_qualifier, "?")

    def test_permissive_policy(self):
        policy = parse_spf("v=spf1 +all")
        self.assertEqual(policy.all_qualifier, "+")

    def test_implicit_pass_qualifier(self):
        policy = parse_spf("v=spf1 all")
        self.assertEqual(policy.all_qualifier, "+")

    def test_ipv4_mechanism(self):
        policy = parse_spf(
            "v=spf1 ip4:192.0.2.0/24 -all"
        )
        self.assertEqual(
            policy.mechanisms[0].name, "ip4"
        )
        self.assertEqual(policy.direct_dns_terms, 0)

    def test_ipv6_mechanism(self):
        policy = parse_spf(
            "v=spf1 ip6:2001:db8::/32 -all"
        )
        self.assertEqual(
            policy.mechanisms[0].name, "ip6"
        )
        self.assertEqual(policy.direct_dns_terms, 0)

    def test_invalid_ipv4(self):
        with self.assertRaises(SPFParseError):
            parse_spf("v=spf1 ip4:999.1.1.1 -all")

    def test_invalid_ipv6(self):
        with self.assertRaises(SPFParseError):
            parse_spf("v=spf1 ip6:2001:xyz::1 -all")

    def test_wrong_ip_version(self):
        with self.assertRaises(SPFParseError):
            parse_spf("v=spf1 ip4:2001:db8::1 -all")

    def test_invalid_cidr(self):
        for record in (
            "v=spf1 ip4:192.0.2.0/33 -all",
            "v=spf1 ip6:2001:db8::/129 -all",
            "v=spf1 a/33 -all",
            "v=spf1 mx//129 -all",
        ):
            with self.subTest(record=record):
                with self.assertRaises(SPFParseError):
                    parse_spf(record)

    def test_a_and_mx_mechanisms(self):
        policy = parse_spf("v=spf1 a mx -all")
        self.assertEqual(policy.direct_dns_terms, 2)

    def test_dual_cidr(self):
        policy = parse_spf(
            "v=spf1 a:mail.example.com/24//64 -all"
        )
        self.assertEqual(policy.direct_dns_terms, 1)

    def test_include_with_underscore(self):
        policy = parse_spf(
            "v=spf1 include:_spf.example.com -all"
        )
        self.assertEqual(
            policy.mechanisms[0].argument,
            "_spf.example.com",
        )
        self.assertEqual(policy.direct_dns_terms, 1)

    def test_redirect_modifier(self):
        policy = parse_spf(
            "v=spf1 redirect=_spf.example.com"
        )
        self.assertEqual(
            policy.redirect,
            "_spf.example.com",
        )
        self.assertEqual(policy.direct_dns_terms, 1)

    def test_duplicate_redirect(self):
        with self.assertRaises(SPFParseError):
            parse_spf(
                "v=spf1 redirect=a.example.com "
                "redirect=b.example.com"
            )

    def test_unknown_mechanism(self):
        with self.assertRaises(SPFParseError):
            parse_spf("v=spf1 unknown -all")

    def test_unknown_modifier_is_ignored(self):
        policy = parse_spf(
            "v=spf1 custom=value -all"
        )
        self.assertEqual(policy.all_qualifier, "-")
        self.assertEqual(policy.direct_dns_terms, 0)

    def test_missing_include_argument(self):
        with self.assertRaises(SPFParseError):
            parse_spf("v=spf1 include: -all")

    def test_invalid_all_argument(self):
        with self.assertRaises(SPFParseError):
            parse_spf("v=spf1 all:example.com")

    def test_invalid_version(self):
        with self.assertRaises(SPFParseError):
            parse_spf("v=spf2 -all")

    def test_case_insensitive_mechanisms(self):
        policy = parse_spf("V=SPF1 MX -ALL")
        self.assertEqual(policy.all_qualifier, "-")
        self.assertEqual(policy.direct_dns_terms, 1)

    def test_dns_lookup_term_count(self):
        policy = parse_spf(
            "v=spf1 a mx "
            "include:_spf.example.com "
            "exists:check.example.com ptr -all"
        )
        self.assertEqual(policy.direct_dns_terms, 5)

    def test_lookup_terms_after_all_are_ignored(self):
        policy = parse_spf(
            "v=spf1 -all include:_spf.example.com"
        )
        self.assertEqual(policy.direct_dns_terms, 0)

    def test_redirect_ignored_when_all_exists(self):
        policy = parse_spf(
            "v=spf1 -all redirect=_spf.example.com"
        )
        self.assertEqual(policy.direct_dns_terms, 0)

    def test_exp_modifier_not_counted(self):
        policy = parse_spf(
            "v=spf1 -all exp=explain.example.com"
        )
        self.assertEqual(policy.direct_dns_terms, 0)


class SPFRecordSelectionTests(unittest.TestCase):

    def test_missing_spf(self):
        records = (
            "google-site-verification=abc123",
            "unrelated TXT record",
        )
        self.assertEqual(select_spf_records(records), ())

    def test_single_spf(self):
        records = (
            "google-site-verification=abc123",
            "v=spf1 -all",
        )
        self.assertEqual(
            select_spf_records(records),
            ("v=spf1 -all",),
        )

    def test_duplicate_spf(self):
        records = (
            "v=spf1 -all",
            "v=spf1 +all",
        )
        self.assertEqual(
            len(select_spf_records(records)), 2
        )

    def test_invalid_version_not_selected(self):
        records = (
            "v=spf10 -all",
            "v=spf2 -all",
            "v=spf1 -all",
        )
        self.assertEqual(
            select_spf_records(records),
            ("v=spf1 -all",),
        )


class SPFRecursiveAnalysisTests(unittest.TestCase):

    def setUp(self):
        self.client = Mock()

    def evidence(
        self,
        domain,
        records=(),
        status=LookupStatus.FOUND,
        detail=None,
    ):
        return MailEvidence(
            query_name=domain,
            record_type="TXT",
            lookup_status=status,
            records=records,
            source="mock_dns",
            detail=detail,
        )

    def analyze(self, record):
        return analyze_spf_dependencies(
            "example.com",
            parse_spf(record),
            self.client,
        )

    def issue_codes(self, result):
        return {issue.code for issue in result.issues}

    def test_no_dependencies(self):
        result = self.analyze("v=spf1 -all")

        self.assertEqual(
            result.status,
            SPFAnalysisStatus.COMPLETE,
        )
        self.assertEqual(result.dns_terms, 0)
        self.client.spf_target.assert_not_called()

    def test_single_include(self):
        self.client.spf_target.return_value = self.evidence(
            "_spf.example.com",
            ("v=spf1 ip4:192.0.2.0/24 -all",),
        )

        result = self.analyze(
            "v=spf1 include:_spf.example.com -all"
        )

        self.assertEqual(
            result.status,
            SPFAnalysisStatus.COMPLETE,
        )
        self.assertEqual(result.dns_terms, 1)
        self.assertIn(
            "_spf.example.com",
            result.visited_domains,
        )
        self.assertEqual(len(result.evidence), 1)

    def test_nested_include(self):
        self.client.spf_target.side_effect = [
            self.evidence(
                "_spf.example.com",
                ("v=spf1 include:mail.example.net -all",),
            ),
            self.evidence(
                "mail.example.net",
                ("v=spf1 mx -all",),
            ),
        ]

        result = self.analyze(
            "v=spf1 include:_spf.example.com -all"
        )

        self.assertEqual(
            result.status,
            SPFAnalysisStatus.COMPLETE,
        )
        self.assertEqual(result.dns_terms, 3)
        self.assertEqual(
            self.client.spf_target.call_count, 2
        )

    def test_redirect(self):
        self.client.spf_target.return_value = self.evidence(
            "_spf.example.com",
            ("v=spf1 mx -all",),
        )

        result = self.analyze(
            "v=spf1 redirect=_spf.example.com"
        )

        self.assertEqual(
            result.status,
            SPFAnalysisStatus.COMPLETE,
        )
        self.assertEqual(result.dns_terms, 2)

    def test_redirect_ignored_after_all(self):
        result = self.analyze(
            "v=spf1 -all redirect=_spf.example.com"
        )

        self.assertEqual(result.dns_terms, 0)
        self.client.spf_target.assert_not_called()

    def test_include_cycle(self):
        self.client.spf_target.return_value = self.evidence(
            "_spf.example.com",
            ("v=spf1 include:example.com -all",),
        )

        result = self.analyze(
            "v=spf1 include:_spf.example.com -all"
        )

        self.assertEqual(
            result.status,
            SPFAnalysisStatus.INCOMPLETE,
        )
        self.assertIn(
            "SPF_DEPENDENCY_CYCLE",
            self.issue_codes(result),
        )
        self.client.spf_target.assert_called_once()

    def test_redirect_cycle(self):
        result = self.analyze(
            "v=spf1 redirect=example.com"
        )

        self.assertIn(
            "SPF_DEPENDENCY_CYCLE",
            self.issue_codes(result),
        )
        self.client.spf_target.assert_not_called()

    def test_missing_dependency(self):
        self.client.spf_target.return_value = self.evidence(
            "_spf.example.com",
            status=LookupStatus.NO_RECORDS,
            detail="NXDOMAIN",
        )

        result = self.analyze(
            "v=spf1 include:_spf.example.com -all"
        )

        self.assertEqual(
            result.status,
            SPFAnalysisStatus.INCOMPLETE,
        )
        self.assertIn(
            "SPF_DEPENDENCY_MISSING",
            self.issue_codes(result),
        )

    def test_dependency_without_spf(self):
        self.client.spf_target.return_value = self.evidence(
            "_spf.example.com",
            ("google-site-verification=abc",),
        )

        result = self.analyze(
            "v=spf1 include:_spf.example.com -all"
        )

        self.assertIn(
            "SPF_DEPENDENCY_MISSING",
            self.issue_codes(result),
        )

    def test_duplicate_dependency(self):
        self.client.spf_target.return_value = self.evidence(
            "_spf.example.com",
            ("v=spf1 -all", "v=spf1 +all"),
        )

        result = self.analyze(
            "v=spf1 include:_spf.example.com -all"
        )

        self.assertIn(
            "SPF_DEPENDENCY_DUPLICATE",
            self.issue_codes(result),
        )

    def test_malformed_dependency(self):
        self.client.spf_target.return_value = self.evidence(
            "_spf.example.com",
            ("v=spf1 unknown -all",),
        )

        result = self.analyze(
            "v=spf1 include:_spf.example.com -all"
        )

        self.assertIn(
            "SPF_DEPENDENCY_MALFORMED",
            self.issue_codes(result),
        )

    def test_dependency_timeout(self):
        self.client.spf_target.return_value = self.evidence(
            "_spf.example.com",
            status=LookupStatus.LOOKUP_FAILED,
            detail="TIMEOUT",
        )

        result = self.analyze(
            "v=spf1 include:_spf.example.com -all"
        )

        self.assertEqual(
            result.status,
            SPFAnalysisStatus.INCOMPLETE,
        )
        self.assertIn(
            "SPF_DEPENDENCY_LOOKUP_FAILED",
            self.issue_codes(result),
        )
        self.assertEqual(
            result.evidence[0].detail, "TIMEOUT"
        )

    def test_dependency_budget_exhausted(self):
        self.client.spf_target.return_value = self.evidence(
            "_spf.example.com",
            status=LookupStatus.NOT_COLLECTED,
            detail="DNS collection budget reached",
        )

        result = self.analyze(
            "v=spf1 include:_spf.example.com -all"
        )

        self.assertEqual(
            result.status,
            SPFAnalysisStatus.INCOMPLETE,
        )

    def test_exact_lookup_limit(self):
        result = self.analyze(
            "v=spf1 " + "a " * 10 + "-all"
        )

        self.assertEqual(result.dns_terms, 10)
        self.assertEqual(
            result.status,
            SPFAnalysisStatus.COMPLETE,
        )

    def test_lookup_limit_exceeded(self):
        result = self.analyze(
            "v=spf1 " + "a " * 11 + "-all"
        )

        self.assertEqual(result.dns_terms, 11)
        self.assertEqual(
            result.status,
            SPFAnalysisStatus.INCOMPLETE,
        )
        self.assertIn(
            "SPF_POTENTIAL_LOOKUP_LIMIT",
            self.issue_codes(result),
        )

    def test_nested_lookup_limit_exceeded(self):
        self.client.spf_target.return_value = self.evidence(
            "_spf.example.com",
            ("v=spf1 " + "a " * 10 + "-all",),
        )

        result = self.analyze(
            "v=spf1 include:_spf.example.com -all"
        )

        self.assertEqual(result.dns_terms, 11)
        self.assertIn(
            "SPF_POTENTIAL_LOOKUP_LIMIT",
            self.issue_codes(result),
        )

    def test_dynamic_macro(self):
        result = self.analyze(
            "v=spf1 include:%{d}.example.net -all"
        )

        self.assertEqual(
            result.status,
            SPFAnalysisStatus.INCOMPLETE,
        )
        self.assertIn(
            "SPF_DYNAMIC_MACRO",
            self.issue_codes(result),
        )
        self.client.spf_target.assert_not_called()

    def test_unreachable_include(self):
        result = self.analyze(
            "v=spf1 -all include:_spf.example.com"
        )

        self.assertEqual(result.dns_terms, 0)
        self.client.spf_target.assert_not_called()


class SPFAssessmentTests(unittest.TestCase):

    def setUp(self):
        self.client = Mock()

    def assess(
        self,
        records=(),
        status=LookupStatus.FOUND,
        detail=None,
    ):
        self.client.spf.return_value = MailEvidence(
            query_name="example.com",
            record_type="TXT",
            lookup_status=status,
            records=records,
            source="mock_dns",
            detail=detail,
        )

        return assess_spf("example.com", self.client)

    def test_restrictive_policy(self):
        findings = self.assess(("v=spf1 -all",))

        self.assertEqual(findings[0].status,
                         AssessmentStatus.PASS)
        self.assertEqual(findings[0].code,
                         "SPF_RESTRICTIVE_POLICY")

    def test_permissive_policy(self):
        findings = self.assess(("v=spf1 +all",))

        self.assertEqual(findings[0].status,
                         AssessmentStatus.FAIL)
        self.assertEqual(findings[0].severity,
                         Severity.HIGH)
        self.assertEqual(findings[0].code,
                         "SPF_PERMISSIVE_ALL")

    def test_implicit_permissive_policy(self):
        findings = self.assess(("v=spf1 all",))

        self.assertEqual(findings[0].code,
                         "SPF_PERMISSIVE_ALL")

    def test_softfail_policy(self):
        findings = self.assess(("v=spf1 ~all",))

        self.assertEqual(findings[0].status,
                         AssessmentStatus.WARNING)
        self.assertEqual(findings[0].code,
                         "SPF_SOFTFAIL_ALL")

    def test_neutral_policy(self):
        findings = self.assess(("v=spf1 ?all",))

        self.assertEqual(findings[0].status,
                         AssessmentStatus.WARNING)
        self.assertEqual(findings[0].code,
                         "SPF_NEUTRAL_ALL")

    def test_missing_record(self):
        findings = self.assess(
            status=LookupStatus.NO_RECORDS
        )

        self.assertEqual(findings[0].code,
                         "SPF_MISSING")
        self.assertEqual(
            findings[0].configuration_status,
            ConfigurationStatus.MISSING,
        )

    def test_unrelated_txt_records(self):
        findings = self.assess(
            ("google-site-verification=abc",)
        )

        self.assertEqual(findings[0].code,
                         "SPF_MISSING")

    def test_duplicate_records(self):
        findings = self.assess(
            ("v=spf1 -all", "v=spf1 +all")
        )

        self.assertEqual(findings[0].code,
                         "SPF_DUPLICATE")
        self.assertEqual(findings[0].status,
                         AssessmentStatus.FAIL)

    def test_malformed_record(self):
        findings = self.assess(
            ("v=spf1 unknown -all",)
        )

        self.assertEqual(findings[0].code,
                         "SPF_MALFORMED")
        self.assertEqual(findings[0].status,
                         AssessmentStatus.FAIL)

    def test_dns_timeout(self):
        findings = self.assess(
            status=LookupStatus.LOOKUP_FAILED,
            detail="TIMEOUT",
        )

        self.assertEqual(findings[0].status,
                         AssessmentStatus.UNKNOWN)
        self.assertEqual(findings[0].code,
                         "SPF_LOOKUP_FAILED")
        self.assertEqual(findings[0].confidence,
                         Confidence.UNKNOWN)

    def test_source_unavailable(self):
        findings = self.assess(
            status=LookupStatus.SOURCE_UNAVAILABLE
        )

        self.assertEqual(findings[0].status,
                         AssessmentStatus.UNKNOWN)
        self.assertEqual(findings[0].code,
                         "SPF_SOURCE_UNAVAILABLE")

    def test_not_checked(self):
        findings = self.assess(
            status=LookupStatus.NOT_COLLECTED
        )

        self.assertEqual(findings[0].status,
                         AssessmentStatus.NOT_CHECKED)

    def test_unrestricted_ipv4(self):
        findings = self.assess(
            ("v=spf1 ip4:0.0.0.0/0 -all",)
        )

        self.assertIn(
            "SPF_UNRESTRICTED_IP_RANGE",
            {f.code for f in findings},
        )
        self.assertNotIn(
            AssessmentStatus.PASS,
            {f.status for f in findings},
        )

    def test_unrestricted_ipv6(self):
        findings = self.assess(
            ("v=spf1 ip6:::/0 -all",)
        )

        self.assertIn(
            "SPF_UNRESTRICTED_IP_RANGE",
            {f.code for f in findings},
        )

    def test_ptr_warning(self):
        findings = self.assess(
            ("v=spf1 ptr -all",)
        )

        self.assertIn(
            "SPF_PTR_MECHANISM",
            {f.code for f in findings},
        )

    def test_missing_terminal_policy(self):
        findings = self.assess(
            ("v=spf1 ip4:192.0.2.1",)
        )

        self.assertIn(
            "SPF_NO_TERMINAL_POLICY",
            {f.code for f in findings},
        )

    def test_lookup_limit_warning(self):
        findings = self.assess(
            ("v=spf1 " + "a " * 11 + "-all",)
        )

        self.assertIn(
            "SPF_POTENTIAL_LOOKUP_LIMIT",
            {f.code for f in findings},
        )
        self.assertNotIn(
            AssessmentStatus.PASS,
            {f.status for f in findings},
        )

    def test_dependency_timeout_prevents_pass(self):
        self.client.spf_target.return_value = MailEvidence(
            query_name="_spf.example.com",
            record_type="TXT",
            lookup_status=LookupStatus.LOOKUP_FAILED,
            detail="TIMEOUT",
        )

        findings = self.assess(
            ("v=spf1 include:_spf.example.com -all",)
        )

        self.assertIn(
            AssessmentStatus.UNKNOWN,
            {f.status for f in findings},
        )
        self.assertNotIn(
            AssessmentStatus.PASS,
            {f.status for f in findings},
        )

    def test_evidence_preserved(self):
        findings = self.assess(("v=spf1 -all",))

        self.assertEqual(
            findings[0].evidence[0].query_name,
            "example.com",
        )
        self.assertEqual(
            findings[0].evidence[0].records,
            ("v=spf1 -all",),
        )

    def test_recommendation_present(self):
        findings = self.assess(("v=spf1 +all",))

        for finding in findings:
            self.assertTrue(finding.recommendation)
            self.assertTrue(finding.explanation)
            self.assertTrue(finding.assessed_at)


    def test_nested_permissive_all(self):
        findings = self.assess_dependency("v=spf1 +all")
        self.assertIn("SPF_NESTED_PERMISSIVE_ALL", {f.code for f in findings})
        self.assertNotIn(AssessmentStatus.PASS, {f.status for f in findings})

    def test_nested_unrestricted_ip(self):
        findings = self.assess_dependency("v=spf1 ip4:0.0.0.0/0 -all")
        self.assertIn("SPF_NESTED_UNRESTRICTED_IP", {f.code for f in findings})

    def test_nested_restrictive_policy(self):
        findings = self.assess_dependency("v=spf1 ip4:192.0.2.0/24 -all")
        self.assertEqual(findings[0].status, AssessmentStatus.PASS)

    def assess_dependency(self, record, root="include:_spf.example.com -all"):
        self.client.spf_target.return_value = MailEvidence(
            "_spf.example.com", "TXT", LookupStatus.FOUND, (record,),
        )
        return self.assess((f"v=spf1 {root}",))

    def test_effective_redirect_policy(self):
        for policy, status in (("-all", AssessmentStatus.PASS), ("+all", AssessmentStatus.FAIL)):
            with self.subTest(policy=policy):
                findings = self.assess_dependency(f"v=spf1 {policy}", "redirect=_spf.example.com")
                self.assertEqual(findings[0].status, status)

    def test_malformed_domain_macros(self):
        for target in ("%q.example.com", "%{x}.example.com", "%{d", "%{drr}.example.com"):
            with self.subTest(target=target), self.assertRaises(SPFParseError):
                parse_spf(f"v=spf1 include:{target} -all")

if __name__ == "__main__":
    unittest.main()
