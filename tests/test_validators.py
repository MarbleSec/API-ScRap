import unittest
from unittest import mock

from apiscrap.validators.base import ValidationStatus
from apiscrap.validators import validate_key
from apiscrap.validators.other_providers import validate_openrouter


class ValidatorTests(unittest.TestCase):
    def test_openrouter_uses_correct_endpoint(self):
        with mock.patch('apiscrap.validators.other_providers.http_request', return_value=(200, '{"data":{}}', {})) as m:
            res = validate_openrouter('sk-or-v1-' + 'a'*64, timeout=3)
        called_url = m.call_args.args[0]
        self.assertEqual(called_url, 'https://openrouter.ai/api/v1/key')
        self.assertEqual(res.status, ValidationStatus.AUTHENTICATED)

    def test_validate_key_maps_401_invalid(self):
        with mock.patch('apiscrap.validators.openai.http_request', return_value=(401, 'unauthorized', {})):
            res = validate_key('openai', 'sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd')
        self.assertEqual(res.status, ValidationStatus.INVALID)

    def test_validate_key_maps_403_restricted(self):
        with mock.patch('apiscrap.validators.openai.http_request', return_value=(403, 'forbidden', {})):
            res = validate_key('openai', 'sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd')
        self.assertEqual(res.status, ValidationStatus.RESTRICTED)

    def test_validate_key_maps_429_rate_limited(self):
        with mock.patch('apiscrap.validators.openai.http_request', return_value=(429, 'rate limit', {})):
            res = validate_key('openai', 'sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd')
        self.assertEqual(res.status, ValidationStatus.RATE_LIMITED)

    def test_validate_key_maps_500_inconclusive(self):
        with mock.patch('apiscrap.validators.openai.http_request', return_value=(500, 'oops', {})):
            res = validate_key('openai', 'sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd')
        self.assertEqual(res.status, ValidationStatus.INCONCLUSIVE)

    def test_validate_key_timeout_inconclusive(self):
        with mock.patch('apiscrap.validators.openai.http_request', side_effect=TimeoutError('timed out')):
            res = validate_key('openai', 'sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd')
        self.assertEqual(res.status, ValidationStatus.INCONCLUSIVE)

    def test_validate_key_network_error(self):
        with mock.patch('apiscrap.validators.openai.http_request', side_effect=ConnectionError('dns fail')):
            res = validate_key('openai', 'sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd')
        self.assertEqual(res.status, ValidationStatus.NETWORK_ERROR)

    def test_unsupported_provider(self):
        res = validate_key('nope', 'secret')
        self.assertEqual(res.status, ValidationStatus.UNSUPPORTED)


if __name__ == '__main__':
    unittest.main()
