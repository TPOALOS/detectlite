"""Tests for rule validation messages."""

import os
import shutil
import tempfile
import textwrap
import unittest

from detectlite.attack import parse_tags, tag_problem, technique_name
from detectlite.lint import lint_document, lint_paths
from detectlite.yamlsubset import loads

GOOD = """
title: Good rule
id: 6f1d1c1e-1111-4222-8333-944444444444
status: test
description: x
tags: [attack.credential_access, attack.t1110.001]
logsource: {product: linux, service: auth}
detection:
  selection: {EventType: x}
  condition: selection
falsepositives: [none]
level: high
tests:
  match: [{EventType: x}]
  nomatch: [{EventType: y}]
"""


def codes(text, severity=None):
    msgs = lint_document(loads(textwrap.dedent(text)))
    return {m.code for m in msgs if severity is None or m.severity == severity}


def mutate(**changes):
    doc = loads(GOOD)
    for key, value in changes.items():
        if value is None:
            doc.pop(key, None)
        else:
            doc[key] = value
    return {m.code for m in lint_document(doc)}


class LintDocumentTests(unittest.TestCase):
    def test_good_rule_is_clean(self):
        self.assertEqual(codes(GOOD), set())

    def test_missing_title(self):
        self.assertIn("DL010", mutate(title=None))

    def test_missing_level(self):
        self.assertIn("DL020", mutate(level=None))

    def test_invalid_level(self):
        self.assertIn("DL021", mutate(level="severe"))

    def test_missing_id_is_warning(self):
        self.assertIn("DL012", mutate(id=None))

    def test_non_uuid_id_is_info(self):
        self.assertIn("DL014", mutate(id="my-rule"))

    def test_invalid_status(self):
        self.assertIn("DL023", mutate(status="beta"))

    def test_missing_detection(self):
        self.assertIn("DL060", mutate(detection=None))

    def test_missing_condition(self):
        self.assertIn("DL064", mutate(detection={"selection": {"A": 1}}))

    def test_undefined_selection_in_condition(self):
        self.assertIn("DL066", mutate(detection={"selection": {"A": 1}, "condition": "selection and filter"}))

    def test_unreachable_selection(self):
        self.assertIn("DL068", mutate(detection={"selection": {"A": 1}, "unused": {"B": 1}, "condition": "selection"}))

    def test_bad_regex(self):
        self.assertIn("DL071", mutate(detection={"s": {"A|re": "(unclosed"}, "condition": "s"}))

    def test_redos_regex(self):
        self.assertIn("DL071", mutate(detection={"s": {"A|re": "(a+)+$"}, "condition": "s"}))

    def test_regex_warning(self):
        self.assertIn("DL073", mutate(detection={"s": {"A|re": r"\d+\d+"}, "condition": "s"}))

    def test_unknown_modifier(self):
        self.assertIn("DL070", mutate(detection={"s": {"A|containz": "x"}, "condition": "s"}))

    def test_unsupported_modifier(self):
        self.assertIn("DL070", mutate(detection={"s": {"A|base64offset|contains": "x"}, "condition": "s"}))

    def test_invalid_tags(self):
        result = mutate(tags=["attack.t11", "attack.Credential_Access", "attack.made_up", "foo.bar", 5])
        self.assertIn("DL032", result)

    def test_duplicate_tag(self):
        self.assertIn("DL033", mutate(tags=["attack.t1110", "attack.t1110"]))

    def test_timeframe_without_aggregation(self):
        self.assertIn("DL075", mutate(detection={"s": {"A": 1}, "timeframe": "5m", "condition": "s"}))

    def test_bad_timeframe(self):
        self.assertIn("DL069", mutate(detection={"s": {"A": 1}, "timeframe": "soon", "condition": "s | count() > 1"}))

    def test_missing_logsource(self):
        self.assertIn("DL050", mutate(logsource=None))

    def test_sequence_lint(self):
        result = codes("title: s\nid: x\nlevel: high\nsequence: [a]\n")
        self.assertTrue({"DL081", "DL082"} <= result)

    def test_unknown_key_info(self):
        self.assertIn("DL025", mutate(colour="blue"))

    def test_not_a_mapping(self):
        self.assertEqual({m.code for m in lint_document(["x"])}, {"DL001"})


class AttackTagTests(unittest.TestCase):
    def test_tag_problems(self):
        self.assertIsNone(tag_problem("attack.t1110.001"))
        self.assertIsNone(tag_problem("attack.credential_access"))
        self.assertIsNone(tag_problem("attack.g0016"))
        self.assertIsNone(tag_problem("cve.2021-44228"))
        self.assertIsNotNone(tag_problem("attack.t1110.1"))
        self.assertIsNotNone(tag_problem("attack.credential-access"))
        self.assertIsNotNone(tag_problem("Attack.T1110"))
        self.assertIsNotNone(tag_problem("cve.log4shell"))
        self.assertIsNotNone(tag_problem(""))

    def test_parse_tags_ordering(self):
        m = parse_tags(["attack.t1548.003", "attack.t1110.001", "attack.impact", "junk", 3])
        self.assertEqual(m.techniques, ["T1110.001", "T1548.003"])
        self.assertEqual(m.tactics, ["privilege_escalation", "defense_evasion", "credential_access", "impact"])

    def test_unknown_technique_kept(self):
        m = parse_tags(["attack.t9999"])
        self.assertEqual((m.techniques, m.tactics), (["T9999"], []))

    def test_technique_name(self):
        self.assertEqual(technique_name("t1110.003"), "Brute Force: Password Spraying")
        self.assertIsNone(technique_name("T9999"))


class LintPathsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="detectlite-lint-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name, text):
        with open(os.path.join(self.tmp, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_yaml_error_reported_with_line(self):
        self.write("a.yml", "title: x\nid: !!str y\n")
        msgs, rules = lint_paths([self.tmp])
        self.assertEqual((msgs[0].code, msgs[0].line), ("DL002", 2))
        self.assertEqual(rules, [])

    def test_duplicate_ids_across_files(self):
        self.write("a.yml", GOOD)
        self.write("b.yml", GOOD)
        msgs, _ = lint_paths([self.tmp])
        self.assertIn("DL085", {m.code for m in msgs})

    def test_empty_file_warning(self):
        self.write("a.yml", "# nothing\n")
        msgs, _ = lint_paths([self.tmp])
        self.assertIn("DL004", {m.code for m in msgs})


if __name__ == "__main__":
    unittest.main()
