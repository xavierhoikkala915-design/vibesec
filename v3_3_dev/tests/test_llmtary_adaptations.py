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
    device_review_focus,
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




    def test_device_classifier_does_not_guess_from_missing_observations(self):
        for asset in ({}, {"address": "192.0.2.1"}, {"address": "10.0.0.254"}):
            with self.subTest(asset=asset):
                result = classify_device(asset)
                self.assertEqual(result["device_type"], "unknown")
                self.assertEqual(result["confidence"], "low")
                self.assertTrue(all(score == 0 for score in result["scores"].values()))

    def test_device_classifier_covers_llmtary_device_families(self):
        cases = [
            ({"address": "192.168.1.1", "open_ports": [{"port": 80}, {"port": 443}, {"port": 53}]}, "router"),
            ({"open_ports": [{"port": 445}, {"port": 3389}], "device": {"os": "Windows Server 2022"}}, "windows_server"),
            ({"open_ports": [{"port": 445}], "device": {"os": "Windows 11"}}, "windows_workstation"),
            ({"open_ports": [{"port": 22}], "device": {"os": "Ubuntu Linux"}}, "linux_server"),
            ({"open_ports": [{"port": 8008}, {"port": 8009}], "label": "Chromecast media device"}, "media_device"),
            ({"open_ports": [{"port": 8080}], "banner": "FastAPI OpenAPI"}, "api_server"),
            ({"open_ports": [{"port": 5432}], "banner": "PostgreSQL database"}, "database_server"),
            ({"open_ports": [{"port": 161}], "banner": "Cisco network appliance"}, "network_appliance"),
            ({"open_ports": [{"port": 23}], "banner": "ESP32 embedded IoT device"}, "iot_device"),
        ]
        for asset, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(classify_device(asset)["device_type"], expected)

    def test_device_review_focus_is_safe_and_tied_to_classification(self):
        asset = {"open_ports": [{"port": 8080}], "banner": "FastAPI OpenAPI"}
        result = device_review_focus(asset)
        self.assertEqual(result["device_type"], "api_server")
        self.assertIn("CORS", " ".join(result["focus_areas"]))
        self.assertEqual(result["automation"], "manual_review_only")
        self.assertNotIn("hydra", " ".join(result["focus_areas"]).lower())
        self.assertNotIn("exploit", " ".join(result["focus_areas"]).lower())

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
