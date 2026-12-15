import io
import unittest
from unittest import mock
import urllib.error

from apiscrap.core.scope import ScopePolicy
from apiscrap.core.fetcher import Fetcher, FetchError


class FakeResp:
    def __init__(self, body=b'ok', status=200, headers=None, url='https://example.com/'):
        self._body = io.BytesIO(body)
        self.status = status
        self.headers = headers or {'Content-Type': 'text/plain; charset=utf-8'}
        self._url = url
    def read(self, n=-1):
        return self._body.read(n)
    def getcode(self):
        return self.status
    def close(self):
        pass


class FetcherTests(unittest.TestCase):
    def _policy(self):
        p = ScopePolicy.from_lines(['example.com'])
        # avoid DNS in tests
        p._resolve_ips = lambda hostname: [mock.Mock(is_private=False, is_loopback=False, is_link_local=False, is_multicast=False, is_reserved=False, is_unspecified=False)]
        return p

    def test_fetch_success(self):
        f = Fetcher(self._policy(), timeout=5, max_bytes=1024)
        resp_obj = FakeResp(b'hello', 200)
        opener = mock.Mock()
        opener.open.return_value = resp_obj
        with mock.patch('urllib.request.build_opener', return_value=opener):
            r = f.fetch('https://example.com/')
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body, 'hello')

    def test_fetch_rejects_out_of_scope(self):
        f = Fetcher(self._policy())
        with self.assertRaises(FetchError) as ctx:
            f.fetch('https://evil.com/')
        self.assertEqual(ctx.exception.kind, 'scope_error')

    def test_redirect_to_out_of_scope_blocked(self):
        f = Fetcher(self._policy())
        redirect_err = urllib.error.HTTPError(
            url='https://example.com/', code=302, msg='Found', hdrs={'Location': 'https://evil.com/x'}, fp=io.BytesIO(b'')
        )
        opener = mock.Mock()
        opener.open.side_effect = redirect_err
        with mock.patch('urllib.request.build_opener', return_value=opener):
            with self.assertRaises(FetchError) as ctx:
                f.fetch('https://example.com/')
        self.assertEqual(ctx.exception.kind, 'scope_error')

    def test_tls_error_classified(self):
        import ssl
        f = Fetcher(self._policy())
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.URLError(ssl.SSLCertVerificationError('bad cert'))
        with mock.patch('urllib.request.build_opener', return_value=opener):
            with self.assertRaises(FetchError) as ctx:
                f.fetch('https://example.com/')
        self.assertEqual(ctx.exception.kind, 'tls_error')

    def test_timeout_classified(self):
        f = Fetcher(self._policy(), retries=0)
        opener = mock.Mock()
        opener.open.side_effect = TimeoutError('timed out')
        with mock.patch('urllib.request.build_opener', return_value=opener):
            with self.assertRaises(FetchError) as ctx:
                f.fetch('https://example.com/')
        self.assertEqual(ctx.exception.kind, 'timeout')


if __name__ == '__main__':
    unittest.main()
