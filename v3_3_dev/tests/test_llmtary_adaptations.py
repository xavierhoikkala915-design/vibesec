from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vibesec_v33.v42.llmtary_adaptations import (
    calculate_cvss31,
    classify_device,
    classify_target_ip,
    cvss31_severity,
    detect_subdomain_takeover_candidate,
    device_evidence_indicators,
    has_active_directory_indicators,
    has_ajp_evidence,
    has_ipv6_evidence,
    has_snmp_evidence,
)


class LLMtaryAdaptationTests(unittest.TestCase):
    def test_cvss_31_known_vector(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.assertEqual(calculate_cvss31(vector), 9.8)
        self.assertEqual(cvss31_severity(9.8), "CRITICAL")

    def test_cvss_rejects_incomplete_or_invalid_vectors(self):
        self.assertIsNone(calculate_cvss31("CVSS:3.1/AV:N/AC:L"))
        self.assertIsNone(calculate_cvss31("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))

    def test_device_classifier_uses_observed_ports_and_banners(self):
        result = classify_device({
            "address": "192.0.2.10",
            "label": "Office printer",
            "metadata": {"ports": [{"port": 9100, "state": "open"}, {"port": 631}]},
        })
        self.assertEqual(result["device_type"], "printer")
        self.assertIn("observed_ports", result)

    def test_takeover_signature_requires_cname_and_body(self):
        self.assertIsNotNone(detect_subdomain_takeover_candidate(
            "demo.github.io", "There isn't a GitHub Pages site here"
        ))
        self.assertIsNone(detect_subdomain_takeover_candidate(
            "demo.github.io", "normal website content"
        ))


    def test_device_classifier_accepts_llmtary_open_ports_shape(self):
        result = classify_device({
            "device": {"hostname": "print-01.lab", "os": "Linux"},
            "open_ports": [{"port": "9100"}, {"port": 631}],
        })
        self.assertEqual(result["device_type"], "printer")
        self.assertIn(631, result["observed_ports"])
        self.assertIn(9100, result["observed_ports"])

    def test_device_evidence_indicators_are_metadata_only(self):
        asset = {
            "device": {
                "ip_address": "2001:db8::10",
                "hostname": "dc01.corp",
                "os": "Windows Server",
            },
            "open_ports": [{"port": "389"}],
            "smb_findings": [{"domain": "CORP"}],
            "metadata": {"ports": [{"port": 161}, {"port": 8009}]},
        }
        result = device_evidence_indicators(asset)
        self.assertTrue(result["active_directory_candidate"])
        self.assertTrue(result["ipv6_observed"])
        self.assertTrue(result["snmp_observed"])
        self.assertTrue(result["ajp_observed"])
        self.assertEqual(result["confidence"], "low")
        self.assertFalse(result["verified"])

    def test_device_evidence_rejects_empty_or_unrelated_observations(self):
        self.assertFalse(has_active_directory_indicators({}))
        self.assertFalse(has_ipv6_evidence({"address": "192.0.2.20"}))
        self.assertFalse(has_snmp_evidence({"banner": "ordinary web server"}))
        self.assertFalse(has_ajp_evidence({"banner": "ordinary HTTP server"}))
        self.assertTrue(has_snmp_evidence({"banner": "SNMPv3 agent"}))
        self.assertTrue(has_ajp_evidence({"banner": "AJP/1.3 connector"}))
        self.assertTrue(has_active_directory_indicators({"hostname": "dc01.corp"}))

    def test_ip_classification_does_not_treat_domain_as_ip(self):
        self.assertEqual(classify_target_ip("192.168.1.10"), "internal_or_lab")
        self.assertEqual(classify_target_ip("example.com"), "not_an_ip_literal")


if __name__ == "__main__":
    unittest.main()
