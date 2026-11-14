"""Tests for the safe YAML-subset parser."""

import math
import random
import unittest

from detectlite.yamlsubset import YAMLError, load_all, loads


class YamlScalarTests(unittest.TestCase):
    def test_plain_string(self):
        self.assertEqual(loads("a: hello world"), {"a": "hello world"})

    def test_int_and_negative(self):
        self.assertEqual(loads("a: 42\nb: -7\nc: +3"), {"a": 42, "b": -7, "c": 3})

    def test_float_and_exponent(self):
        self.assertEqual(loads("a: 3.5\nb: 1e3\nc: .5"), {"a": 3.5, "b": 1000.0, "c": 0.5})

    def test_special_floats(self):
        doc = loads("a: .inf\nb: -.inf\nc: .nan")
        self.assertEqual(doc["a"], float("inf"))
        self.assertEqual(doc["b"], float("-inf"))
        self.assertTrue(math.isnan(doc["c"]))

    def test_bools_yaml12(self):
        self.assertEqual(loads("a: true\nb: False\nc: TRUE"), {"a": True, "b": False, "c": True})

    def test_yes_no_stay_strings(self):
        self.assertEqual(loads("a: yes\nb: no\nc: on\nd: off"), {"a": "yes", "b": "no", "c": "on", "d": "off"})

    def test_nulls(self):
        self.assertEqual(loads("a: ~\nb: null\nc:"), {"a": None, "b": None, "c": None})

    def test_leading_zero_stays_string(self):
        self.assertEqual(loads("mode: 0755"), {"mode": "0755"})

    def test_hex_and_octal(self):
        self.assertEqual(loads("a: 0x1F\nb: 0o17"), {"a": 31, "b": 15})

    def test_huge_number_stays_string(self):
        digits = "9" * 100
        self.assertEqual(loads(f"a: {digits}"), {"a": digits})

    def test_keys_are_always_strings(self):
        self.assertEqual(loads("1: one\ntrue: x"), {"1": "one", "true": "x"})

    def test_url_with_hash_is_not_comment(self):
        self.assertEqual(loads("u: http://example.com/a#frag"), {"u": "http://example.com/a#frag"})

    def test_colon_without_space_in_value(self):
        self.assertEqual(loads("t: 10:00:01"), {"t": "10:00:01"})


class YamlQuotedTests(unittest.TestCase):
    def test_double_quoted_escapes(self):
        self.assertEqual(loads(r'a: "x\ty\n\"q\" \\ \u00e9 \x41"'), {"a": 'x\ty\n"q" \\ \u00e9 A'})

    def test_single_quoted_doubling(self):
        self.assertEqual(loads("a: 'it''s # not a comment'"), {"a": "it's # not a comment"})

    def test_quoted_key(self):
        self.assertEqual(loads('"a b": 1\n\'c|d\': 2'), {"a b": 1, "c|d": 2})

    def test_quoted_value_with_colon_space(self):
        self.assertEqual(loads('a: "x: y"'), {"a": "x: y"})

    def test_comment_after_quoted(self):
        self.assertEqual(loads('a: "v" # c'), {"a": "v"})

    def test_text_after_quoted_rejected(self):
        with self.assertRaises(YAMLError):
            loads('a: "v" junk')

    def test_unknown_escape_rejected(self):
        with self.assertRaises(YAMLError):
            loads(r'a: "\q"')

    def test_surrogate_escape_rejected(self):
        with self.assertRaises(YAMLError):
            loads(r'a: "\ud800"')

    def test_unterminated_quote_has_line(self):
        with self.assertRaises(YAMLError) as cm:
            loads("a: 1\nb: 'oops")
        self.assertEqual(cm.exception.line, 2)


class YamlBlockTests(unittest.TestCase):
    def test_nested_mapping(self):
        self.assertEqual(loads("a:\n  b:\n    c: 1\n  d: 2"), {"a": {"b": {"c": 1}, "d": 2}})

    def test_sequence_of_scalars(self):
        self.assertEqual(loads("- a\n- b\n- 3"), ["a", "b", 3])

    def test_sequence_same_indent_as_key(self):
        self.assertEqual(loads("k:\n- a\n- b\nz: 1"), {"k": ["a", "b"], "z": 1})

    def test_sequence_of_mappings(self):
        self.assertEqual(loads("- a: 1\n  b: 2\n- a: 3"), [{"a": 1, "b": 2}, {"a": 3}])

    def test_nested_sequences(self):
        self.assertEqual(loads("- - a\n  - b\n- - c"), [["a", "b"], ["c"]])

    def test_empty_item(self):
        self.assertEqual(loads("- \n- x"), [None, "x"])

    def test_comments_and_blank_lines(self):
        self.assertEqual(loads("# top\n\na: 1  # c\n\n# x\nb: 2\n"), {"a": 1, "b": 2})

    def test_literal_block(self):
        self.assertEqual(loads("a: |\n  l1\n    l2\n  l3\nb: 1"), {"a": "l1\n  l2\nl3\n", "b": 1})

    def test_literal_strip(self):
        self.assertEqual(loads("a: |-\n  x\n  y\n"), {"a": "x\ny"})

    def test_literal_keep(self):
        self.assertEqual(loads("a: |+\n  x\n\n\nb: 1"), {"a": "x\n\n\n", "b": 1})

    def test_folded_block(self):
        self.assertEqual(loads("a: >\n  one\n  two\n\n  three\n"), {"a": "one two\nthree\n"})

    def test_folded_keeps_more_indented(self):
        self.assertEqual(loads("a: >-\n  one\n    code\n  two"), {"a": "one\n  code\ntwo"})

    def test_block_scalar_explicit_indent(self):
        self.assertEqual(loads("a: |2\n    x\n  y\n"), {"a": "  x\ny\n"})

    def test_block_scalar_in_sequence(self):
        self.assertEqual(loads("- |\n  text\n- b"), ["text\n", "b"])

    def test_block_scalar_keeps_hash(self):
        self.assertEqual(loads("a: |\n  # not a comment\n"), {"a": "# not a comment\n"})

    def test_empty_block_scalar(self):
        self.assertEqual(loads("a: |\nb: 1"), {"a": "", "b": 1})

    def test_invalid_block_header(self):
        with self.assertRaises(YAMLError):
            loads("a: |x\n  t")

    def test_top_level_scalar(self):
        self.assertEqual(loads("just text"), "just text")

    def test_crlf_input(self):
        self.assertEqual(loads("a: 1\r\nb: 2\r\n"), {"a": 1, "b": 2})

    def test_bom_is_stripped(self):
        self.assertEqual(loads("\ufeffa: 1"), {"a": 1})

    def test_bytes_input(self):
        self.assertEqual(loads(b"a: 1"), {"a": 1})


class YamlFlowTests(unittest.TestCase):
    def test_flow_list(self):
        self.assertEqual(loads("a: [x, 'y z', 3, null]"), {"a": ["x", "y z", 3, None]})

    def test_flow_map(self):
        self.assertEqual(loads("a: {k: v, n: 1, q: 'a, b'}"), {"a": {"k": "v", "n": 1, "q": "a, b"}})

    def test_nested_flow(self):
        self.assertEqual(loads("a: {l: [1, {b: c}]}"), {"a": {"l": [1, {"b": "c"}]}})

    def test_flow_spanning_lines(self):
        self.assertEqual(loads("a: [1,\n  2,\n  3]\nb: x"), {"a": [1, 2, 3], "b": "x"})

    def test_flow_trailing_comma(self):
        self.assertEqual(loads("a: [1, 2, ]"), {"a": [1, 2]})

    def test_flow_map_value_with_colon(self):
        self.assertEqual(loads('a: {t: 2026-11-15T10:00:01Z, u: "http://x"}'),
                         {"a": {"t": "2026-11-15T10:00:01Z", "u": "http://x"}})

    def test_flow_empty(self):
        self.assertEqual(loads("a: []\nb: {}"), {"a": [], "b": {}})

    def test_flow_in_sequence(self):
        self.assertEqual(loads("- {a: 1}\n- [2]"), [{"a": 1}, [2]])

    def test_unterminated_flow(self):
        with self.assertRaises(YAMLError):
            loads("a: [1, 2")

    def test_flow_pair_in_list_rejected(self):
        with self.assertRaises(YAMLError):
            loads("a: [k: v]")

    def test_flow_duplicate_key_rejected(self):
        with self.assertRaises(YAMLError):
            loads("a: {k: 1, k: 2}")


class YamlRejectTests(unittest.TestCase):
    def assertRejected(self, text, fragment=None, line=None):
        with self.assertRaises(YAMLError) as cm:
            load_all(text)
        if fragment:
            self.assertIn(fragment, str(cm.exception))
        if line is not None:
            self.assertEqual(cm.exception.line, line)
        return cm.exception

    def test_anchor(self):
        self.assertRejected("a: &x 1", "anchors", 1)

    def test_alias(self):
        self.assertRejected("a: 1\nb: *x", "aliases", 2)

    def test_tag(self):
        self.assertRejected("a: !!python/object:os.system x", "tags")

    def test_tag_in_sequence(self):
        self.assertRejected("- !foo bar", "tags")

    def test_alias_in_flow(self):
        self.assertRejected("a: [*x]", "aliases")

    def test_merge_key(self):
        self.assertRejected("<<: {a: 1}", "merge")

    def test_complex_key(self):
        self.assertRejected("? a\n: b", "'?'")

    def test_directive(self):
        self.assertRejected("%YAML 1.2\n---\na: 1", "directives")

    def test_tab_indentation(self):
        self.assertRejected("a:\n\tb: 1", "tabs", 2)

    def test_duplicate_key(self):
        self.assertRejected("a: 1\nb: 2\na: 3", "duplicate", 3)

    def test_bad_indentation(self):
        self.assertRejected("a:\n    b: 1\n  c: 2", "indentation")

    def test_multiline_plain_scalar(self):
        self.assertRejected("a: one\n   two")

    def test_inline_nested_mapping(self):
        self.assertRejected("a: b: c", "one line")

    def test_control_characters(self):
        self.assertRejected("a: x\x07y", "control")

    def test_invalid_utf8(self):
        self.assertRejected(b"a: \xff\xfe", "UTF-8")

    def test_reserved_indicator(self):
        self.assertRejected("a: @x")

    def test_content_after_document_marker(self):
        self.assertRejected("--- a: 1")

    def test_size_limit(self):
        with self.assertRaises(YAMLError):
            loads("a: " + "x" * 200, max_bytes=100)

    def test_depth_limit(self):
        text = "".join(" " * (2 * i) + f"k{i}:\n" for i in range(50)) + " " * 100 + "v: 1\n"
        with self.assertRaises(YAMLError):
            loads(text, max_depth=10)

    def test_flow_depth_limit(self):
        with self.assertRaises(YAMLError):
            loads("a: " + "[" * 100 + "]" * 100, max_depth=20)

    def test_node_limit(self):
        with self.assertRaises(YAMLError):
            loads("a: [" + ", ".join(["1"] * 500) + "]", max_nodes=100)

    def test_wrong_input_type(self):
        with self.assertRaises(YAMLError):
            loads(12345)

    def test_non_str_input_never_evaluated(self):
        # a would-be object constructor stays inert data or is refused
        self.assertEqual(loads("a: '!!python/object/apply:os.system [id]'"), {"a": "!!python/object/apply:os.system [id]"})


class YamlMultiDocTests(unittest.TestCase):
    def test_multiple_documents(self):
        self.assertEqual(load_all("---\na: 1\n---\nb: 2\n...\n---\nc: 3"), [{"a": 1}, {"b": 2}, {"c": 3}])

    def test_empty_documents_skipped(self):
        self.assertEqual(load_all("---\n# only a comment\n---\na: 1\n---\n"), [{"a": 1}])

    def test_loads_rejects_multiple(self):
        with self.assertRaises(YAMLError):
            loads("a: 1\n---\nb: 2")

    def test_line_numbers_across_documents(self):
        with self.assertRaises(YAMLError) as cm:
            load_all("a: 1\n---\nb: 2\nc: &x 3")
        self.assertEqual(cm.exception.line, 4)

    def test_empty_stream(self):
        self.assertEqual(load_all(""), [])
        self.assertIsNone(loads("   \n# nothing\n"))


SEED_DOC = """\
title: Seed rule # comment
id: 0e6c7f1e-0000-4000-8000-000000000001
tags:
  - attack.t1110.001
  - "quoted # tag"
detection:
  selection:
    EventType: ssh_failed_password
    CommandLine|contains|all:
      - curl
      - '| sh'
  more:
    - a: 1
      b: [x, "y", 3.5]
    - c: {k: v, n: null}
  condition: selection and not more
desc: |
  line one
    indented
folded: >-
  a
  b
---
second: [1, 2, {x: y}]
"""
_ALPHABET = list(" \t\n-:#'\"[]{},|>&*!?%@`\\.0123456789abcxyz~\r") + [
    "\\x", "\\u", "---", "...", "|-", ">+2", "  ", "- ", ": ", "\x00", "\u202e", "\udc80"]


class YamlFuzzTests(unittest.TestCase):
    """Random mutations must only ever raise YAMLError."""

    def _fuzz(self, seed, iterations):
        rng = random.Random(seed)
        for _ in range(iterations):
            chars = list(SEED_DOC)
            for _ in range(rng.randint(1, 10)):
                op = rng.random()
                pos = rng.randrange(len(chars) + 1)
                if op < 0.4:
                    chars.insert(pos, rng.choice(_ALPHABET))
                elif op < 0.7 and chars:
                    del chars[min(pos, len(chars) - 1)]
                elif chars:
                    chars[min(pos, len(chars) - 1)] = rng.choice(_ALPHABET)
            text = "".join(chars)
            try:
                load_all(text)
            except YAMLError:
                pass
            except Exception as exc:  # pragma: no cover - failure path
                self.fail(f"{type(exc).__name__}: {exc} for input {text!r}")

    def test_fuzz_mutations_a(self):
        self._fuzz(1, 1500)

    def test_fuzz_mutations_b(self):
        self._fuzz(2, 1500)

    def test_fuzz_line_shuffles(self):
        rng = random.Random(3)
        lines = SEED_DOC.splitlines()
        for _ in range(500):
            sample = lines[:]
            rng.shuffle(sample)
            sample = sample[:rng.randint(1, len(sample))]
            try:
                load_all("\n".join(sample))
            except YAMLError:
                pass

    def test_fuzz_random_bytes(self):
        rng = random.Random(4)
        for _ in range(500):
            data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 80)))
            try:
                load_all(data)
            except YAMLError:
                pass

    def test_fuzz_truncations(self):
        for cut in range(len(SEED_DOC)):
            try:
                load_all(SEED_DOC[:cut])
            except YAMLError:
                pass

    def test_seed_parses(self):
        docs = load_all(SEED_DOC)
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0]["detection"]["more"][0]["b"], ["x", "y", 3.5])
        self.assertEqual(docs[0]["folded"], "a b")


if __name__ == "__main__":
    unittest.main()
