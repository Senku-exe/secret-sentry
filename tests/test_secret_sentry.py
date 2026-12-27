import unittest
from secret_sentry.core import scan_text, shannon_entropy

class TestSecretSentry(unittest.TestCase):
    def test_detects_entropy_and_signature_and_respects_ignore(self):
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        sample = f'aws_key = "{fake_aws}"\napi_key = "aB3xK9mP2qR7zW4nL8vC1"\nsecret = "xK9mP2qR7zW4nL8vC1aB3" # secret-sentry: ignore\n'
        f = scan_text(sample)
        rules = [x["rule_id"] for x in f]
        self.assertIn("SS001", rules)
        self.assertIn("SS100", rules)
        self.assertEqual(len([x for x in f if x["line"] == 3]), 0)
        self.assertGreater(shannon_entropy("aB3xK9mP2qR7zW4nL8vC1"), 3.7)
