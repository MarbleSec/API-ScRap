import unittest
from unittest import mock

from apiscrap.core.scope import ScopePolicy, ScopeError


class ScopeTests(unittest.TestCase):
    def test_allows_in_scope_https_url(self):
        policy = ScopePolicy.from_lines(['example.com'])
        with mock.patch.object(ScopePolicy, '_resolve_ips', return_value=[mock.Mock(is_private=False, is_loopback=False, is_link_local=False, is_multicast=False, is_reserved=False, is_unspecified=False)]):
            url = policy.validate_url('https://example.com/app.js')
        self.assertEqual(url, 'https://example.com/app.js')

    def test_rejects_out_of_scope_host(self):
        policy = ScopePolicy.from_lines(['example.com'])
        with self.assertRaises(ScopeError):
            policy.validate_url('https://evil.com/app.js')

    def test_rejects_non_http_scheme(self):
        policy = ScopePolicy.from_lines(['example.com'])
        with self.assertRaises(ScopeError):
            policy.validate_url('file:///etc/passwd')

    def test_rejects_userinfo(self):
        policy = ScopePolicy.from_lines(['example.com'])
        with self.assertRaises(ScopeError):
            policy.validate_url('https://user@example.com/')

    def test_redirect_to_out_of_scope_rejected(self):
        policy = ScopePolicy.from_lines(['example.com'])
        with self.assertRaises(ScopeError):
            policy.validate_redirect('https://example.com/', 'https://evil.com/steal')

    def test_redirect_relative_allowed(self):
        policy = ScopePolicy.from_lines(['example.com'])
        with mock.patch.object(ScopePolicy, '_resolve_ips', return_value=[mock.Mock(is_private=False, is_loopback=False, is_link_local=False, is_multicast=False, is_reserved=False, is_unspecified=False)]):
            url = policy.validate_redirect('https://example.com/a', '/b.js')
        self.assertEqual(url, 'https://example.com/b.js')

    def test_private_ip_blocked_by_default(self):
        policy = ScopePolicy.from_lines(['example.com'])
        fake_ip = mock.Mock(is_private=True, is_loopback=False, is_link_local=False, is_multicast=False, is_reserved=False, is_unspecified=False)
        with mock.patch.object(ScopePolicy, '_resolve_ips', return_value=[fake_ip]):
            with self.assertRaises(ScopeError):
                policy.validate_url('https://example.com/')

    def test_private_ip_allowed_when_enabled(self):
        policy = ScopePolicy.from_lines(['internal.local'], allow_private_networks=True)
        fake_ip = mock.Mock(is_private=True, is_loopback=True, is_link_local=False, is_multicast=False, is_reserved=False, is_unspecified=False)
        with mock.patch.object(ScopePolicy, '_resolve_ips', return_value=[fake_ip]):
            url = policy.validate_url('https://internal.local/')
        self.assertEqual(url, 'https://internal.local/')


if __name__ == '__main__':
    unittest.main()
