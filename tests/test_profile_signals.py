"""The request profile's signals, on requests whose shape is the point.

Each case is a request the CSIC 2010 application really received, either in its
benign capture or in its attack capture, and the signal is what the profile
learned from benign traffic alone. The benign capture must stay clean: a signal
that fires on it is a false positive the repository ships as a test.
"""
import os
import unittest

from loghawk.parsers import parse_file
from loghawk.profile import RequestProfile, request_params

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROFILE = os.path.join(ROOT, "rules", "request-profile.json")
BENIGN = os.path.join(ROOT, "samples", "benign", "http-normal-sample.txt")


def profile():
    return RequestProfile.load(PROFILE)


def flat(method="GET", url="", body=""):
    return {
        "http_method": method,
        "url": url,
        "url_decoded": url,
        "body": body,
        "body_decoded": body,
    }


class SignalTests(unittest.TestCase):
    def setUp(self):
        self.profile = profile()
        self.base = "http://localhost:8080/tienda1"

    def test_method_outside_the_vocabulary(self):
        self.assertEqual(self.profile.unseen_method("PUT"), "PUT")
        self.assertEqual(self.profile.unseen_method("GET"), "")
        self.assertEqual(self.profile.unseen_method("POST"), "")

    def test_path_appended_after_a_served_file(self):
        served = self.base + "/global/menum.jsp"
        self.assertTrue(self.profile.appended_path(served + "/4861362529278789730"))
        self.assertTrue(self.profile.appended_path(served + "/"))
        self.assertEqual(self.profile.appended_path(served), "")

    def test_path_unserved_in_a_served_directory(self):
        self.assertTrue(self.profile.unserved_path(self.base + "/asf-logo-wide"))
        self.assertTrue(self.profile.unserved_path(self.base + "/miembros/imagenes.BAK"))
        self.assertEqual(self.profile.unserved_path(self.base + "/index.jsp"), "")

    def test_a_truncated_target_is_not_an_unserved_file(self):
        # The repository's benign capture carries this request: the target was cut
        # where a longer served path begins, which is a capture artefact.
        self.assertEqual(self.profile.unserved_path(self.base + "/publico/miembro"), "")

    def test_value_outside_its_field_domain(self):
        self.assertTrue(self.profile.value_violations([("precio", "85+")]))
        self.assertTrue(self.profile.value_violations([("modo", "insertar+")]))
        self.assertTrue(self.profile.value_violations([("email", "a@b@c.es")]))
        self.assertEqual(self.profile.value_violations([("precio", "85"), ("modo", "registro")]), [])

    def test_a_single_valued_field_is_not_a_domain(self):
        # errorMsg only ever carried one value in benign traffic, which is a
        # sample rather than a vocabulary: a new message must not alert.
        self.assertNotIn("errorMsg", self.profile.domains)

    def test_benign_capture_raises_no_signal(self):
        profile = self.profile
        for event in parse_file(BENIGN, fmt="httpraw"):
            signals = profile.annotate(event.flat())
            raised = {name: value for name, value in signals.items()
                      if name != "profile_applied" and value}
            self.assertEqual(raised, {}, "benign request %r raised %r" % (event.flat().get("url"), raised))

    def test_parameters_are_split_before_decoding(self):
        pairs = request_params(flat(url=self.base + "/publico/entrar.jsp?login=dpnq%26a&modo=entrar"))
        self.assertIn(("login", "dpnq&a"), pairs)


if __name__ == "__main__":
    unittest.main()
