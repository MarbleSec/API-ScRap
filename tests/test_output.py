import os
import stat
import tempfile
import unittest

from apiscrap.reporting.findings import Finding
from apiscrap.reporting.output import FindingsWriter, ensure_private_file, write_generic_findings_jsonl


class OutputTests(unittest.TestCase):
    def test_write_plaintext_finding(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, 'found_llm_keys.txt')
            w = FindingsWriter(path, overwrite=False, append=False)
            w.prepare()
            f = Finding(
                secret_type='llm_credential_candidate', provider='openai', confidence='high',
                source_url='https://example.com/app.js', line_number=42, detection_method='pattern:openai',
                context='ctx', masked_secret='sk-proj-...abcd', secret='sk-proj-FAKEFAKEFAKEFAKEFAKEFAKE',
                validation_status='AUTHENTICATED', validation_detail='HTTP 200'
            )
            w.append_finding(f)
            content = open(path, 'r', encoding='utf-8').read()
            self.assertIn('provider=openai', content)
            self.assertIn('key=sk-proj-FAKEFAKEFAKEFAKEFAKEFAKE', content)
            self.assertIn('validation_status=AUTHENTICATED', content)

    def test_existing_file_not_overwritten_without_flag(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, 'found_llm_keys.txt')
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write('original')
            w = FindingsWriter(path, overwrite=False, append=False)
            with self.assertRaises(FileExistsError):
                w.prepare()
            self.assertEqual(open(path).read(), 'original')

    def test_append_mode(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, 'found_llm_keys.txt')
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write('original\n')
            w = FindingsWriter(path, overwrite=False, append=True)
            w.prepare()
            f = Finding('llm_credential_candidate','openai','high','https://example.com',1,'pattern','ctx','sk-...abcd','sk-proj-FAKEFAKEFAKEFAKEFAKE','AUTHENTICATED','HTTP 200')
            w.append_finding(f)
            content = open(path).read()
            self.assertTrue(content.startswith('original\n'))
            self.assertIn('key=sk-proj-FAKEFAKEFAKEFAKEFAKE', content)

    def test_generic_jsonl_masks_secret(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, 'generic.jsonl')
            f = Finding('generic_secret_candidate','slack-token','medium','https://example.com',1,'pattern','ctx','xoxb-...abcd','xoxb-FAKEFAKEFAKEFAKEFAKE')
            write_generic_findings_jsonl(path, [f], overwrite=False, append=False)
            content = open(path).read()
            self.assertIn('masked_secret', content)
            self.assertNotIn('xoxb-FAKEFAKEFAKEFAKEFAKE', content)

    @unittest.skipUnless(hasattr(os, 'stat'), 'stat not available')
    def test_private_file_mode_posix(self):
        if os.name != 'posix':
            self.skipTest('POSIX-only')
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, 'keys.txt')
            ensure_private_file(path)
            mode = stat.S_IMODE(os.stat(path).st_mode)
            self.assertEqual(mode, 0o600)


if __name__ == '__main__':
    unittest.main()
