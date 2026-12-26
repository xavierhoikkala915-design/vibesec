import unittest

from vibesec_v33.security import analyze_response_headers


class SecurityReviewTests(unittest.TestCase):
    def test_passive_review_does_not_claim_verified_vulnerability(self):
        result = analyze_response_headers({
            "url": "https://lab.example.test/",
            "status": 200,
            "headers": {"content-security-policy": "default-src 'self'", "x-content-type-options": "nosniff"},
            "cookie_flags": ["secure", "httponly"],
        })
        self.assertEqual(result["classification"], "security_header_review")
        self.assertTrue(all(item["requires_manual_verification"] for item in result["checks"]))
        self.assertTrue(all(item["confidence"] in {"informational", "low"} for item in result["checks"]))

    def test_hsts_check_only_for_https(self):
        https = analyze_response_headers({"url": "https://lab.example.test", "headers": {}})
        http = analyze_response_headers({"url": "http://lab.example.test", "headers": {}})
        self.assertTrue(any(item["title"] == "HTTP Strict Transport Security" for item in https["checks"]))
        self.assertFalse(any(item["title"] == "HTTP Strict Transport Security" for item in http["checks"]))


if __name__ == "__main__":
    unittest.main()
