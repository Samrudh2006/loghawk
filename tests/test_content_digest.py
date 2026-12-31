"""A digest over a file's content must not depend on the checkout's line endings.

A Windows checkout writes CRLF where the commit holds LF, so a stamp hashed over raw
bytes reports a correct page as not the build's - green on Linux, red on Windows, which
is the leg nobody runs locally. The three cases below are the whole rule: CRLF is the
same content, a real difference is still a difference, and a binary is never normalised.
"""
import hashlib
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.content import content_bytes, content_digest, digest_of  # noqa: E402


class Content(unittest.TestCase):
    def test_crlf_is_the_same_content_as_lf(self):
        lf = b"<html>\n<body>\nLogHawk\n</body>\n</html>\n"
        crlf = lf.replace(b"\n", b"\r\n")
        self.assertEqual(content_digest(lf).hexdigest(), content_digest(crlf).hexdigest())

    def test_a_real_difference_is_still_a_difference(self):
        one = b"<html>\n72 rules\n</html>\n"
        two = b"<html>\n73 rules\n</html>\n"
        self.assertNotEqual(content_digest(one).hexdigest(), content_digest(two).hexdigest())

    def test_a_binary_is_hashed_as_it_is(self):
        png = b"\x89PNG\r\n\x1a\n\x00\x00IHDR" + b"a\r\nb"
        self.assertEqual(hashlib.sha256(png).hexdigest(), content_digest(png).hexdigest())
        self.assertEqual(png, content_bytes(png))

    def test_the_repository_carries_crlf_fixtures_on_purpose(self):
        """The bytes are pinned, not converted: a line-ending policy would rewrite data.

        samples/evtx/*.xml and samples/openssh-sample.txt hold CRLF because that is what
        the source data holds. The fix is `* -text` in .gitattributes - no conversion in
        either direction, so the checkout is byte-exact everywhere and these fixtures keep
        the bytes the parsers are tested against - and content-aware normalisation in the
        digest for the case where a checkout ignores it anyway.
        """
        fixture = os.path.join(ROOT, "samples", "openssh-sample.txt")
        if not os.path.exists(fixture):
            self.skipTest("the sample corpus is not in this checkout")
        with open(fixture, "rb") as handle:
            raw = handle.read()
        self.assertIn(b"\r\n", raw, "this fixture is meant to carry CRLF")
        attributes = os.path.join(ROOT, ".gitattributes")
        self.assertTrue(os.path.exists(attributes), "the checkout bytes are not pinned")
        with open(attributes, encoding="utf-8") as handle:
            lines = [line.strip() for line in handle]
        self.assertIn("* -text", lines, "a conversion would rewrite this fixture")

    def test_the_page_digest_is_what_the_stamp_records(self):
        page = os.path.join(ROOT, "index.html")
        if not os.path.exists(page):
            self.skipTest("no page in this checkout")
        with open(page, "rb") as handle:
            raw = handle.read()
        crlf = raw.replace(b"\n", b"\r\n")
        self.assertEqual(digest_of(page), content_digest(crlf).hexdigest()[:16])


if __name__ == "__main__":
    unittest.main()
