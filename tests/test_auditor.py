import unittest
import auditor


class AuditTests(unittest.TestCase):
    def test_demo_scores(self):
        self.assertEqual(auditor.assess(auditor.demo_evidence(False)[0]), (85, 100, 'Medium'))
        self.assertEqual(auditor.assess(auditor.demo_evidence(True)[0]), (100, 100, 'Low'))

    def test_unknown_and_override(self):
        data = auditor.demo_evidence(True)[0]
        data['FW-01'] = ('Unknown', 'permission denied')
        data['ACC-02'] = ('Unknown', 'permission denied')
        self.assertEqual(auditor.assess(data), (None, 70, 'Undetermined'))
        data['ACC-01'] = ('Fail', 'Unexpected UID 0')
        self.assertEqual(auditor.assess(data), (None, 70, 'High'))

    def test_escaping(self):
        data, inventory = auditor.demo_evidence()
        data['FW-01'] = ('Fail', '<script>alert(1)</script>')
        report = auditor.make_report(data, inventory, 'Demo')
        self.assertNotIn('<script>alert(1)</script>', report)
        self.assertIn('&lt;script&gt;', report)

    def test_file_override(self):
        data = auditor.demo_evidence(True)[0]
        data['FILE-01'] = ('Fail', '/etc/shadow safe; Failed: /etc/passwd')
        self.assertEqual(auditor.assess(data)[2], 'Medium')
        data['FILE-01'] = ('Fail', 'Failed: /etc/shadow')
        self.assertEqual(auditor.assess(data)[2], 'High')


if __name__ == '__main__':
    unittest.main()
