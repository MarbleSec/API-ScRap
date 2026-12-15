import unittest
from apiscrap.detectors.classifier import classify_llm_secret


class ClassifierTests(unittest.TestCase):
    def test_openai_project_key(self):
        c = classify_llm_secret('sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd')
        self.assertEqual(c.provider, 'openai')
        self.assertIn('openai', c.candidates)

    def test_anthropic_key(self):
        c = classify_llm_secret('sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd')
        self.assertEqual(c.provider, 'anthropic')

    def test_groq_key(self):
        c = classify_llm_secret('gsk_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd')
        self.assertEqual(c.provider, 'groq')

    def test_openrouter_key(self):
        c = classify_llm_secret('sk-or-v1-' + 'a'*64)
        self.assertEqual(c.provider, 'openrouter')

    def test_google_aiza_with_gemini_context(self):
        c = classify_llm_secret('AIzaSyDUMMYDUMMYDUMMYDUMMYDUMMYDUMMY123', context='GEMINI_API_KEY=AIza...')
        self.assertEqual(c.provider, 'google')
        self.assertEqual(c.candidates, ['google'])

    def test_google_aiza_without_context_not_llm(self):
        c = classify_llm_secret('AIzaSyDUMMYDUMMYDUMMYDUMMYDUMMYDUMMY123', context='google maps')
        self.assertEqual(c.provider, 'unknown')
        self.assertEqual(c.candidates, [])

    def test_ambiguous_sk_no_context(self):
        c = classify_llm_secret('sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd')
        self.assertEqual(c.provider, 'unknown')
        self.assertEqual(c.candidates, [])

    def test_ambiguous_sk_with_deepseek_context(self):
        c = classify_llm_secret('sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd', context='DEEPSEEK_API_KEY=...')
        self.assertIn('deepseek', c.candidates)

    def test_placeholder_rejected(self):
        c = classify_llm_secret('YOUR_API_KEY_HERE')
        self.assertEqual(c.candidates, [])


if __name__ == '__main__':
    unittest.main()
