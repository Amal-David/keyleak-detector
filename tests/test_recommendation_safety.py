import subprocess
import sys
import unittest
from pathlib import Path

from app import get_recommendation


ROOT = Path(__file__).resolve().parents[1]


class AppStartupSafetyTests(unittest.TestCase):
    def test_import_does_not_fetch_mutable_remote_patterns(self):
        source = """
import requests
import socket
attempts = []
def deny(*_args, **_kwargs):
    attempts.append(("requests.get", _args, _kwargs))
    raise AssertionError("app import attempted network access")
def deny_connect(_socket, address):
    attempts.append(("socket.connect", address))
    raise AssertionError("app import attempted network access")
requests.get = deny
socket.socket.connect = deny_connect
import app
assert app.SECRET_PATTERNS
assert not attempts, f"app import attempted network access: {attempts!r}"
"""
        result = subprocess.run(
            [sys.executable, "-c", source],
            cwd=ROOT,
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class CredentialRecommendationSafetyTests(unittest.TestCase):
    CREDENTIAL_TYPES = (
        "aws_key",
        "google_api_key",
        "google_vertex_api_key",
        "stripe_key",
        "slack_token",
        "github_pat",
        "github_fine_grained_pat",
        "github_oauth",
        "sendgrid_api_key",
        "square_access_token",
        "pypi_upload_token",
        "heroku_api_key",
        "mailgun_api_key",
        "twilio_api_key",
        "openai_api_key",
        "anthropic_api_key",
        "gemini_api_key",
        "huggingface_token",
        "cohere_api_key",
        "openrouter_api_key",
        "replicate_api_key",
        "together_api_key",
        "perplexity_api_key",
        "mistral_api_key",
        "ai21_api_key",
        "anyscale_api_key",
        "deepinfra_api_key",
        "groq_api_key",
        "fireworks_api_key",
        "api_key",
    )

    def test_recommendations_never_encourage_live_credential_testing(self):
        forbidden = (
            "curl ",
            "get-caller-identity",
            "test validity",
            "test:",
            "twine upload",
        )
        for finding_type in self.CREDENTIAL_TYPES:
            with self.subTest(finding_type=finding_type):
                recommendation = get_recommendation(finding_type, "synthetic", "fixture")
                lowered = recommendation.lower()
                for phrase in forbidden:
                    self.assertNotIn(phrase, lowered)

    def test_jwt_guidance_keeps_inspection_local(self):
        recommendation = get_recommendation("jwt_token", "synthetic", "fixture")
        self.assertIn("local decoder", recommendation)
        self.assertNotIn("jwt.io", recommendation)


if __name__ == "__main__":
    unittest.main()
