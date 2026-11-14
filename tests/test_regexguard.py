"""Tests for the ReDoS heuristics."""

import unittest

from detectlite.regexguard import RegexRejected, check_regex, compile_guarded


class RegexGuardTests(unittest.TestCase):
    def assertRejected(self, pattern):
        problems, _ = check_regex(pattern)
        self.assertTrue(problems, f"{pattern!r} should be rejected")

    def assertAccepted(self, pattern):
        problems, _ = check_regex(pattern)
        self.assertEqual(problems, [], f"{pattern!r} should be accepted")

    def test_classic_nested_plus(self):
        self.assertRejected("(a+)+$")

    def test_nested_star_with_optional(self):
        self.assertRejected(r"(\w*\s?)*")

    def test_nested_in_non_capturing_group(self):
        self.assertRejected(r"(?:x\d+)*y")

    def test_overlapping_alternation(self):
        self.assertRejected("(a|ab)*c")

    def test_alternation_with_class(self):
        self.assertRejected(r"(\d|x\w)+$")

    def test_large_bounded_repeat_counts(self):
        self.assertRejected(r"(a{1,100}){1,100}")

    def test_invalid_regex(self):
        problems, _ = check_regex("(unclosed")
        self.assertTrue(problems[0].startswith("invalid regex"))

    def test_too_long(self):
        self.assertRejected("a" * 5000)

    def test_non_string(self):
        self.assertRejected(None)

    def test_safe_patterns(self):
        for p in [r"\bunion[\s+]+(all[\s+]+)?select\b", r"(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b",
                  r"^\d{3}$", "(ab|cd)+", r"\s+\S+", "a{2,5}", r"(?:a|b)+"]:
            with self.subTest(p=p):
                self.assertAccepted(p)

    def test_adjacent_quantifier_warning(self):
        problems, warnings = check_regex(r"\d+\d+")
        self.assertEqual(problems, [])
        self.assertTrue(warnings)

    def test_dot_star_pair_warning(self):
        self.assertTrue(check_regex(".*.*x")[1])

    def test_backreference_warning(self):
        self.assertTrue(any("back-reference" in w for w in check_regex(r"(\w)\1")[1]))

    def test_compile_guarded(self):
        self.assertTrue(compile_guarded(r"ab+c").search("xabbbc"))
        with self.assertRaises(RegexRejected):
            compile_guarded("(a*)*")


if __name__ == "__main__":
    unittest.main()
