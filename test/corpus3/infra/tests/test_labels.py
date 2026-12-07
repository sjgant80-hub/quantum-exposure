import unittest

from report.labels import render_label


class LabelTests(unittest.TestCase):
    def test_aes256_label_renders(self):
        self.assertEqual(render_label("a"), "Strong")

    def test_rsa_label_is_marked_legacy(self):
        self.assertIn("legacy", render_label("b"))

    def test_sha256_column_title(self):
        self.assertEqual(render_label("d"), "Summary")

    def test_unknown_key_falls_back(self):
        self.assertEqual(render_label("zzz"), "Unknown")


if __name__ == "__main__":
    unittest.main()
