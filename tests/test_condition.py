"""Tests for the condition grammar, quantifiers and aggregations."""

import unittest

from detectlite.condition import (And, ConditionError, Name, Not, Or, Quantified, describe, evaluate,
                                  parse_condition)

NAMES = ["selection", "selection_a", "selection_b", "filter", "filter_x", "keywords", "_helper"]


def ev(cond, true_names, names=NAMES):
    parsed = parse_condition(cond, names)
    return evaluate(parsed.expr, lambda n: n in true_names)


class ConditionParseTests(unittest.TestCase):
    def test_single_name(self):
        self.assertEqual(parse_condition("selection", NAMES).expr, Name("selection"))

    def test_precedence_not_and_or(self):
        expr = parse_condition("selection or filter and not keywords", NAMES).expr
        self.assertEqual(expr, Or((Name("selection"), And((Name("filter"), Not(Name("keywords")))))))

    def test_parentheses(self):
        expr = parse_condition("(selection or filter) and keywords", NAMES).expr
        self.assertIsInstance(expr, And)

    def test_keywords_case_insensitive(self):
        self.assertTrue(ev("selection AND NOT filter", {"selection"}))

    def test_undefined_selection(self):
        with self.assertRaises(ConditionError) as cm:
            parse_condition("selection and nope", NAMES)
        self.assertIn("undefined", str(cm.exception))

    def test_missing_paren(self):
        with self.assertRaises(ConditionError):
            parse_condition("(selection or filter", NAMES)

    def test_trailing_garbage(self):
        with self.assertRaises(ConditionError):
            parse_condition("selection filter", NAMES)

    def test_bad_character(self):
        with self.assertRaises(ConditionError):
            parse_condition("selection & filter", NAMES)

    def test_empty(self):
        with self.assertRaises(ConditionError):
            parse_condition("  ", NAMES)

    def test_near_unsupported(self):
        with self.assertRaises(ConditionError):
            parse_condition("selection | near filter", NAMES)

    def test_bare_wildcard_rejected(self):
        with self.assertRaises(ConditionError):
            parse_condition("selection*", NAMES)

    def test_deep_nesting_limited(self):
        with self.assertRaises(ConditionError):
            parse_condition("(" * 200 + "selection" + ")" * 200, NAMES)

    def test_many_nots_limited(self):
        with self.assertRaises(ConditionError):
            parse_condition("not " * 200 + "selection", NAMES)

    def test_referenced_names(self):
        parsed = parse_condition("1 of selection_* and not filter", NAMES)
        self.assertEqual(parsed.names, ["filter", "selection_a", "selection_b"])


class QuantifierTests(unittest.TestCase):
    def test_one_of_pattern(self):
        self.assertTrue(ev("1 of selection_*", {"selection_b"}))
        self.assertFalse(ev("1 of selection_*", {"selection"}))

    def test_all_of_pattern(self):
        self.assertTrue(ev("all of selection_*", {"selection_a", "selection_b"}))
        self.assertFalse(ev("all of selection_*", {"selection_a"}))

    def test_any_of(self):
        self.assertTrue(ev("any of filter*", {"filter_x"}))

    def test_one_of_them_excludes_underscore(self):
        parsed = parse_condition("1 of them", NAMES)
        self.assertNotIn("_helper", parsed.expr.names)
        self.assertFalse(ev("1 of them", {"_helper"}))

    def test_all_of_them(self):
        names = ["a", "b"]
        self.assertTrue(ev("all of them", {"a", "b"}, names))
        self.assertFalse(ev("all of them", {"a"}, names))

    def test_n_of(self):
        self.assertTrue(ev("2 of selection*", {"selection", "selection_b"}))
        self.assertFalse(ev("2 of selection*", {"selection"}))

    def test_n_larger_than_matches_rejected(self):
        with self.assertRaises(ConditionError):
            parse_condition("5 of selection_*", NAMES)

    def test_pattern_without_match(self):
        with self.assertRaises(ConditionError):
            parse_condition("1 of nothing_*", NAMES)

    def test_quantified_combined(self):
        self.assertTrue(ev("1 of selection_* and not 1 of filter*", {"selection_a"}))
        self.assertFalse(ev("1 of selection_* and not 1 of filter*", {"selection_a", "filter"}))

    def test_describe(self):
        text = describe(parse_condition("1 of selection_* and not filter", NAMES).expr)
        self.assertEqual(text, "any of [selection_a, selection_b] AND NOT filter")
        self.assertIsInstance(parse_condition("all of them", NAMES).expr, Quantified)


class AggregationParseTests(unittest.TestCase):
    def test_count_by(self):
        agg = parse_condition("selection | count() by SrcIp > 5", NAMES).aggregation
        self.assertEqual((agg.field, agg.group_by, agg.op, agg.threshold), (None, ("SrcIp",), ">", 5.0))

    def test_count_field_by_gte(self):
        agg = parse_condition("selection | count(User) by SrcIp >= 3", NAMES).aggregation
        self.assertEqual((agg.field, agg.op), ("User", ">="))
        self.assertTrue(agg.satisfied(3))
        self.assertFalse(agg.satisfied(2))

    def test_count_without_group(self):
        agg = parse_condition("selection | count() > 10", NAMES).aggregation
        self.assertEqual(agg.group_by, ())

    def test_multiple_group_fields(self):
        agg = parse_condition("selection | count() by SrcIp, User > 1", NAMES).aggregation
        self.assertEqual(agg.group_by, ("SrcIp", "User"))

    def test_dotted_fields(self):
        agg = parse_condition("selection | count(user.name) by source.ip > 1", NAMES).aggregation
        self.assertEqual((agg.field, agg.group_by), ("user.name", ("source.ip",)))

    def test_less_than_unsupported(self):
        with self.assertRaises(ConditionError):
            parse_condition("selection | count() by SrcIp < 5", NAMES)

    def test_other_functions_unsupported(self):
        with self.assertRaises(ConditionError):
            parse_condition("selection | max(Bytes) by SrcIp > 5", NAMES)

    def test_two_pipes_rejected(self):
        with self.assertRaises(ConditionError):
            parse_condition("selection | count() > 1 | count() > 2", NAMES)

    def test_missing_number(self):
        with self.assertRaises(ConditionError):
            parse_condition("selection | count() by SrcIp >", NAMES)

    def test_describe_aggregation(self):
        agg = parse_condition("selection | count(User) by SrcIp >= 3", NAMES).aggregation
        self.assertEqual(agg.describe(), "at least 3 distinct values of 'User' per 'SrcIp'")


if __name__ == "__main__":
    unittest.main()
