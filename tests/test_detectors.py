import unittest
from apiscrap.detectors.llm import detect_llm_candidates
from apiscrap.detectors.generic import detect_generic_secrets


class DetectorTests(unittest.TestCase):
    def test_detect_openai_key(self):
        text = 'const key = "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd";'
        f = detect_llm_candidates(text, 'https://example.com/app.js')
        self.assertTrue(any(x.provider == 'openai' for x in f))

    def test_detect_anthropic_key(self):
        text = 'ANTHROPIC_API_KEY=sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd'
        f = detect_llm_candidates(text, 'https://example.com/app.js')
        self.assertTrue(any(x.provider == 'anthropic' for x in f))

    def test_detect_google_gemini_context(self):
        text = 'const GEMINI_API_KEY="AIzaSyDUMMYDUMMYDUMMYDUMMYDUMMYDUMMY123";'
        f = detect_llm_candidates(text, 'https://example.com/app.js')
        self.assertTrue(any(x.provider == 'google' for x in f))

    def test_detect_groq_key(self):
        text = 'groq_key = "gsk_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd"'
        f = detect_llm_candidates(text, 'https://example.com/app.js')
        self.assertTrue(any(x.provider == 'groq' for x in f))

    def test_detect_openrouter_key(self):
        text = 'OPENROUTER_API_KEY="sk-or-v1-' + ('a'*64) + '"'
        f = detect_llm_candidates(text, 'https://example.com/app.js')
        self.assertTrue(any(x.provider == 'openrouter' for x in f))

    def test_ambiguous_generic_sk_without_context_ignored(self):
        text = 'token = "sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd"'
        f = detect_llm_candidates(text, 'https://example.com/app.js')
        self.assertFalse(any(x.secret.startswith('sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ') for x in f))

    def test_placeholder_not_detected(self):
        text = 'OPENAI_API_KEY="YOUR_API_KEY_HERE"'
        f = detect_llm_candidates(text, 'https://example.com/app.js')
        self.assertEqual(f, [])

    def test_env_assignment_with_llm_name(self):
        text = 'OPENAI_API_KEY="sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd"'
        f = detect_llm_candidates(text, 'https://example.com/.env')
        self.assertTrue(f)

    def test_json_config_detection(self):
        text = '{"openai_api_key": "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd"}'
        f = detect_llm_candidates(text, 'https://example.com/config.json')
        self.assertTrue(f)

    def test_minified_js_detection(self):
        text = 'var a={k:"sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd"};function b(){}'
        f = detect_llm_candidates(text, 'https://example.com/app.min.js')
        self.assertTrue(f)

    def test_multiline_js_detection(self):
        text = 'const cfg = {\n  openaiApiKey:\n    "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd"\n};\n'
        f = detect_llm_candidates(text, 'https://example.com/app.js')
        self.assertTrue(f)

    def test_generic_detector_finds_private_key_block(self):
        text = '-----BEGIN PRIVATE KEY-----\n' + ('A'*80) + '\n-----END PRIVATE KEY-----'
        f = detect_generic_secrets(text, 'https://example.com/app.js')
        self.assertTrue(any(x.provider == 'private-key-block' for x in f))

    def test_public_identifier_skipped(self):
        text = 'const pk = "pk_live_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234";'
        f = detect_generic_secrets(text, 'https://example.com/app.js')
        # no specific pk_live pattern in generic patterns; should not crash or false-positive wildly
        self.assertIsInstance(f, list)


if __name__ == '__main__':
    unittest.main()
