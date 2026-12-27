import unittest

from vibesec_v33.assessment import AssessmentError, analyze_snapshot


class PassiveAssessmentTests(unittest.TestCase):
    def test_rejects_non_http_target(self):
        with self.assertRaises(AssessmentError):
            analyze_snapshot({"url": "file:///etc/passwd"})

    def test_https_page_reports_missing_headers_as_observations(self):
        result = analyze_snapshot({"url": "https://lab.example.test/", "headers": {}})
        rules = {row["rule_id"] for row in result["findings"]}
        self.assertIn("headers.csp_missing", rules)
        self.assertIn("headers.hsts_missing", rules)
        self.assertEqual(result["summary"]["verified_vulnerabilities"], 0)
        self.assertTrue(all(row["requires_manual_verification"] for row in result["findings"]))

    def test_http_transport_is_flagged_without_claiming_exploitation(self):
        result = analyze_snapshot({"url": "http://lab.example.test/"})
        transport = next(row for row in result["findings"] if row["rule_id"] == "transport.http")
        self.assertEqual(transport["severity"], "medium")
        self.assertEqual(result["active_payloads_sent"], 0)

    def test_password_get_form_is_reported_without_form_submission(self):
        result = analyze_snapshot({
            "url": "https://lab.example.test/login",
            "forms": [{"method": "GET", "action_origin": "https://lab.example.test",
                       "action_scheme": "https", "has_password": True}],
        })
        self.assertIn("forms.password_get.1", {row["rule_id"] for row in result["findings"]})
        self.assertEqual(result["forms_submitted"], 0)
        self.assertFalse(result["credential_values_collected"])

    def test_external_password_form_destination_is_a_review_lead(self):
        result = analyze_snapshot({
            "url": "https://app.example.test/login",
            "forms": [{"method": "POST", "action_origin": "https://other.example.test",
                       "action_scheme": "https", "has_password": True}],
        })
        finding = next(row for row in result["findings"] if row["rule_id"] == "forms.password_external.1")
        self.assertEqual(finding["status"], "needs_verification")
        self.assertEqual(finding["severity"], "high")

    def test_mixed_active_and_blank_target_links_are_detected(self):
        result = analyze_snapshot({
            "url": "https://lab.example.test/",
            "resources": [{"kind": "script", "scheme": "http", "host": "cdn.example.test"}],
            "unsafe_blank_links": 2,
        })
        rules = {row["rule_id"] for row in result["findings"]}
        self.assertIn("content.mixed_active", rules)
        self.assertIn("dom.blank_target_rel", rules)

    def test_wildcard_cors_is_only_an_informational_review_lead(self):
        result = analyze_snapshot({
            "url": "https://lab.example.test/",
            "headers": {"Access-Control-Allow-Origin": "*"},
        })
        finding = next(row for row in result["findings"] if row["rule_id"] == "headers.cors_wildcard")
        self.assertEqual(finding["severity"], "info")
        self.assertEqual(finding["status"], "needs_verification")

    def test_cookie_attribute_capture_never_contains_values(self):
        result = analyze_snapshot({
            "url": "https://lab.example.test/",
            "cookie_flags": ["secure", "httponly"],
        })
        finding = next(row for row in result["findings"] if row["rule_id"] == "cookies.attribute_metadata")
        self.assertEqual(finding["evidence"]["observed_attribute_names"], ["httponly", "secure"])
        self.assertFalse(finding["evidence"]["values_collected"])
        self.assertNotIn("cookie_values", result)

    def test_surface_inventory_lists_only_same_origin_paths(self):
        result = analyze_snapshot({
            "url": "https://lab.example.test/",
            "links": [
                {"origin": "https://lab.example.test", "pathname": "/login"},
                {"origin": "https://lab.example.test", "pathname": "/admin"},
                {"origin": "https://outside.example", "pathname": "/"},
                {"origin": "", "pathname": ""},
            ],
        })
        surface = result["surface"]
        self.assertEqual(surface["same_origin_link_count"], 2)
        self.assertEqual(surface["external_link_count"], 1)
        self.assertEqual(surface["discovered_same_origin_routes"], ["/admin", "/login"])
        self.assertEqual(surface["additional_requests_sent"], 0)

    def test_server_header_is_informational(self):
        result = analyze_snapshot({
            "url": "https://lab.example.test/",
            "headers": {"Server": "Example/1.2"},
        })
        finding = next(row for row in result["findings"] if row["rule_id"] == "headers.server_disclosure")
        self.assertEqual(finding["severity"], "info")
        self.assertEqual(finding["confidence"], "low")


if __name__ == "__main__":
    unittest.main()
