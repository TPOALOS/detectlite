"""Tests for field matching, modifiers, wildcards and selections."""

import unittest

from detectlite.matchers import (MISSING, CompileError, EventContext, FieldCondition, compile_selection,
                                 glob_match, lookup, parse_wildcards)
from detectlite.matchers import _segments  # noqa: internal helper under test


def fc(key, values, event):
    return FieldCondition(key, values).match(EventContext(event))


def glob(pattern, text):
    return glob_match(_segments(parse_wildcards(pattern)), text)


class GlobTests(unittest.TestCase):
    def test_exact(self):
        self.assertTrue(glob("abc", "abc"))
        self.assertFalse(glob("abc", "abcd"))

    def test_star_anywhere(self):
        self.assertTrue(glob("a*c", "abbbc"))
        self.assertTrue(glob("*b*", "abc"))
        self.assertFalse(glob("a*c", "abcd"))

    def test_question_mark(self):
        self.assertTrue(glob("a?c", "abc"))
        self.assertFalse(glob("a?c", "ac"))

    def test_escaped_wildcards_are_literal(self):
        self.assertTrue(glob(r"a\*b", "a*b"))
        self.assertFalse(glob(r"a\*b", "axxb"))
        self.assertTrue(glob(r"a\?b", "a?b"))

    def test_escaped_backslash(self):
        self.assertTrue(glob(r"c:\\win", "c:\\win"))

    def test_lone_backslash_literal(self):
        self.assertTrue(glob(r"c:\win", "c:\\win"))

    def test_overlapping_segments(self):
        self.assertTrue(glob("*aa*aa*", "aaaa"))
        self.assertFalse(glob("*aa*aa*", "aaa"))
        self.assertTrue(glob("ab*ba", "aba") is False)

    def test_question_in_middle_segment(self):
        self.assertTrue(glob("*x?z*", "aaxyzbb"))
        self.assertFalse(glob("*x?z*", "xz"))

    def test_consecutive_stars_collapse(self):
        self.assertEqual(parse_wildcards("a**b").count("a"), 1)
        self.assertTrue(glob("a**b", "ab"))

    def test_pathological_input_is_fast(self):
        # wildcard matching is segment search, not backtracking
        self.assertFalse(glob("*a*a*a*a*a*a*a*a*b", "a" * 50000))


class LookupTests(unittest.TestCase):
    def test_flat_key(self):
        self.assertEqual(lookup({"a": 1}, "a"), 1)

    def test_missing(self):
        self.assertIs(lookup({"a": 1}, "b"), MISSING)

    def test_dotted_exact_key_wins(self):
        self.assertEqual(lookup({"a.b": 1, "a": {"b": 2}}, "a.b"), 1)

    def test_nested_path(self):
        self.assertEqual(lookup({"process": {"command": {"line": "x"}}}, "process.command.line"), "x")

    def test_nested_key_with_dot(self):
        self.assertEqual(lookup({"a": {"b.c": 5}}, "a.b.c"), 5)

    def test_list_in_path(self):
        self.assertEqual(lookup({"a": [{"b": 1}, {"c": 2}, {"b": 3}]}, "a.b"), [1, 3])

    def test_path_through_scalar(self):
        self.assertIs(lookup({"a": "x"}, "a.b"), MISSING)


class FieldModifierTests(unittest.TestCase):
    def test_equality_case_insensitive(self):
        self.assertTrue(fc("User", "ROOT", {"User": "root"}))

    def test_cased(self):
        self.assertFalse(fc("User|cased", "ROOT", {"User": "root"}))
        self.assertTrue(fc("User|cased", "root", {"User": "root"}))

    def test_list_is_or(self):
        self.assertTrue(fc("User", ["alice", "root"], {"User": "root"}))
        self.assertFalse(fc("User", ["alice", "bob"], {"User": "root"}))

    def test_contains(self):
        self.assertTrue(fc("CommandLine|contains", "WGET", {"CommandLine": "sudo wget x"}))

    def test_startswith_endswith(self):
        self.assertTrue(fc("Path|startswith", "/admin", {"Path": "/admin/x"}))
        self.assertFalse(fc("Path|startswith", "/admin", {"Path": "/x/admin"}))
        self.assertTrue(fc("Path|endswith", ".php", {"Path": "/x.PHP"}))

    def test_contains_all(self):
        self.assertTrue(fc("C|contains|all", ["curl", "| sh"], {"C": "curl x | sh"}))
        self.assertFalse(fc("C|contains|all", ["curl", "| sh"], {"C": "curl x"}))

    def test_contains_with_wildcard(self):
        self.assertTrue(fc("C|contains", "base64*-d", {"C": "echo x | base64 --wrap=0 -d"}))

    def test_wildcard_equality(self):
        self.assertTrue(fc("Image", "*/bash", {"Image": "/usr/bin/bash"}))
        self.assertFalse(fc("Image", "*/bash", {"Image": "/usr/bin/bash5"}))

    def test_regex_case_sensitive_by_default(self):
        self.assertFalse(fc("C|re", "^CURL", {"C": "curl x"}))
        self.assertTrue(fc("C|re|i", "^CURL", {"C": "curl x"}))

    def test_regex_search_semantics(self):
        self.assertTrue(fc("C|re", r"\bnc\b", {"C": "x nc -l"}))

    def test_regex_multiline_flag(self):
        self.assertTrue(fc("C|re|m", "^b", {"C": "a\nb"}))
        self.assertFalse(fc("C|re", "^b", {"C": "a\nb"}))

    def test_regex_rejects_redos(self):
        with self.assertRaises(CompileError):
            FieldCondition("C|re", "(a+)+$")

    def test_regex_invalid(self):
        with self.assertRaises(CompileError):
            FieldCondition("C|re", "([")

    def test_cidr_v4(self):
        self.assertTrue(fc("SrcIp|cidr", "203.0.113.0/24", {"SrcIp": "203.0.113.9"}))
        self.assertFalse(fc("SrcIp|cidr", "203.0.113.0/24", {"SrcIp": "198.51.100.9"}))

    def test_cidr_v6_and_mismatch(self):
        self.assertTrue(fc("SrcIp|cidr", "2001:db8::/32", {"SrcIp": "2001:db8::1"}))
        self.assertFalse(fc("SrcIp|cidr", "2001:db8::/32", {"SrcIp": "203.0.113.1"}))

    def test_cidr_v4_mapped(self):
        self.assertTrue(fc("SrcIp|cidr", "203.0.113.0/24", {"SrcIp": "::ffff:203.0.113.5"}))

    def test_cidr_garbage_value(self):
        self.assertFalse(fc("SrcIp|cidr", "10.0.0.0/8", {"SrcIp": "not-an-ip"}))

    def test_cidr_invalid_rule(self):
        with self.assertRaises(CompileError):
            FieldCondition("SrcIp|cidr", "10.0.0.0/33")

    def test_numeric_comparisons(self):
        ev = {"Status": 404}
        self.assertTrue(fc("Status|gte", 400, ev))
        self.assertTrue(fc("Status|lt", 500, ev))
        self.assertFalse(fc("Status|gt", 404, ev))
        self.assertTrue(fc("Status|lte", 404, ev))

    def test_numeric_string_event_value(self):
        self.assertTrue(fc("Status|gte", 400, {"Status": "404"}))
        self.assertFalse(fc("Status|gte", 400, {"Status": "abc"}))

    def test_numeric_rule_value_must_be_number(self):
        with self.assertRaises(CompileError):
            FieldCondition("Status|gt", "many")

    def test_exists(self):
        self.assertTrue(fc("User|exists", True, {"User": "x"}))
        self.assertFalse(fc("User|exists", True, {}))
        self.assertTrue(fc("User|exists", False, {}))

    def test_exists_needs_bool(self):
        with self.assertRaises(CompileError):
            FieldCondition("User|exists", "yes")

    def test_null_matches_missing_or_null(self):
        self.assertTrue(fc("User", None, {}))
        self.assertTrue(fc("User", None, {"User": None}))
        self.assertFalse(fc("User", None, {"User": "x"}))

    def test_int_rule_value_matches_string(self):
        self.assertTrue(fc("EventID", 4624, {"EventID": "4624"}))
        self.assertTrue(fc("EventID", "4624", {"EventID": 4624}))

    def test_bool_event_value(self):
        self.assertTrue(fc("InvalidUser", True, {"InvalidUser": True}))
        self.assertTrue(fc("InvalidUser", "true", {"InvalidUser": True}))

    def test_list_event_value_any(self):
        self.assertTrue(fc("Tags", "prod", {"Tags": ["dev", "PROD"]}))

    def test_dict_event_value_does_not_match(self):
        self.assertFalse(fc("A", "x", {"A": {"x": 1}}))

    def test_unknown_modifier(self):
        with self.assertRaises(CompileError):
            FieldCondition("A|bogus", "x")

    def test_unsupported_sigma_modifier(self):
        with self.assertRaises(CompileError) as cm:
            FieldCondition("A|windash", "x")
        self.assertIn("not supported", str(cm.exception))

    def test_conflicting_modifiers(self):
        for key in ("A|contains|startswith", "A|re|contains", "A|cidr|gt", "A|lt|gt", "A|i"):
            with self.subTest(key=key), self.assertRaises(CompileError):
                FieldCondition(key, "1")

    def test_empty_value_list(self):
        with self.assertRaises(CompileError):
            FieldCondition("A", [])

    def test_nested_value_rejected(self):
        with self.assertRaises(CompileError):
            FieldCondition("A", [{"x": 1}])

    def test_long_values_are_bounded(self):
        self.assertFalse(fc("C|contains", "needle", {"C": "x" * 200000 + "needle"}))

    def test_empty_field_name_searches_all_values(self):
        self.assertTrue(fc("|contains", "evil", {"a": "x", "b": {"c": "an EVIL thing"}}))


class SelectionTests(unittest.TestCase):
    def test_map_is_and(self):
        sel = compile_selection("s", {"A": "1", "B": "2"})
        self.assertTrue(sel.match(EventContext({"A": "1", "B": "2"})))
        self.assertFalse(sel.match(EventContext({"A": "1", "B": "3"})))

    def test_list_of_maps_is_or(self):
        sel = compile_selection("s", [{"A": "1"}, {"B": "2"}])
        self.assertTrue(sel.match(EventContext({"B": "2"})))
        self.assertFalse(sel.match(EventContext({"A": "2"})))

    def test_keywords(self):
        sel = compile_selection("k", ["mimikatz", "lsadump"])
        self.assertTrue(sel.match(EventContext({"msg": "running LSADUMP::sam", "n": 1})))
        self.assertFalse(sel.match(EventContext({"msg": "nothing"})))

    def test_single_keyword(self):
        self.assertTrue(compile_selection("k", "evil").match(EventContext({"m": {"deep": ["an evil x"]}})))

    def test_numeric_keyword(self):
        self.assertTrue(compile_selection("k", [4444]).match(EventContext({"port": 4444})))

    def test_mixed_list_rejected(self):
        with self.assertRaises(CompileError):
            compile_selection("s", [{"A": 1}, "kw"])

    def test_empty_rejected(self):
        for value in ([], {}, None, True):
            with self.subTest(value=value), self.assertRaises(CompileError):
                compile_selection("s", value)

    def test_describe_and_fields(self):
        sel = compile_selection("s", {"CommandLine|contains": ["a", "b"], "User": "root"})
        self.assertEqual(sel.fields(), ["CommandLine", "User"])
        text = sel.describe()[0]
        self.assertIn("contains 'a' OR contains 'b'", text)
        self.assertIn("field 'User' equals 'root'", text)


if __name__ == "__main__":
    unittest.main()
