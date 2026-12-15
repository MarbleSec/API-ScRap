import unittest
from apiscrap.cli import build_parser, validate_args


class CLITests(unittest.TestCase):
    def test_validate_requires_scope_in_main_flow(self):
        p = build_parser()
        args = p.parse_args(['https://example.com'])
        self.assertEqual(args.urls, ['https://example.com'])
        self.assertFalse(args.validate)

    def test_invalid_threads_rejected(self):
        p = build_parser()
        args = p.parse_args(['-f', 'urls.txt', '--scope', 'example.com', '-t', '0'])
        with self.assertRaises(SystemExit):
            validate_args(args)

    def test_overwrite_append_conflict(self):
        p = build_parser()
        args = p.parse_args(['-f', 'urls.txt', '--scope', 'example.com', '--overwrite', '--append'])
        with self.assertRaises(SystemExit):
            validate_args(args)


if __name__ == '__main__':
    unittest.main()
