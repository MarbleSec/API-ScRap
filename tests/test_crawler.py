import unittest
from apiscrap.core.crawler import extract_asset_refs, extract_sourcemap_ref, same_origin


class CrawlerTests(unittest.TestCase):
    def test_extract_script_and_link(self):
        html = '''<html><head>
        <script src="/static/app.js"></script>
        <link rel="stylesheet" href="/static/app.css">
        </head></html>'''
        refs = extract_asset_refs(html, 'https://example.com/index.html')
        self.assertIn('https://example.com/static/app.js', refs)
        self.assertIn('https://example.com/static/app.css', refs)

    def test_extract_sourcemap_ref(self):
        js = "console.log('hi');\n//# sourceMappingURL=app.js.map"
        ref = extract_sourcemap_ref(js, 'https://example.com/static/app.js')
        self.assertEqual(ref, 'https://example.com/static/app.js.map')

    def test_same_origin(self):
        self.assertTrue(same_origin('https://example.com/a', 'https://example.com/b.js'))
        self.assertFalse(same_origin('https://example.com/a', 'https://cdn.example.com/b.js'))


if __name__ == '__main__':
    unittest.main()
