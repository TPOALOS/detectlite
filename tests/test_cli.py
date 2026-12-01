"""CLI tests: commands, output formats and exit codes."""

import contextlib
import gzip
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from detectlite.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

AUTH_LOG = "".join(
    f"Nov 15 10:00:{i:02d} web01 sshd[100]: Failed password for root from 203.0.113.5 port 4000{i} ssh2\n"
    for i in range(6)
) + "Nov 15 10:01:00 web01 sshd[101]: Accepted password for root from 203.0.113.5 port 40100 ssh2\n"

RULE = """\
title: Test curl rule
id: 7d0b5a8e-0000-4000-8000-000000000001
status: test
description: test
tags: [attack.execution, attack.t1059.004]
logsource: {product: linux, category: process_creation}
detection:
  selection:
    CommandLine|contains: curl
  condition: selection
falsepositives: [tests]
level: medium
tests:
  match: [{CommandLine: curl x}]
  nomatch: [{CommandLine: ls}]
"""


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="detectlite-cli-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name, text, binary=False):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb" if binary else "w", **({} if binary else {"encoding": "utf-8"})) as fh:
            fh.write(text)
        return path


class RunCommandTests(CliTestBase):
    def test_alerts_exit_one(self):
        log = self.write("auth.log", AUTH_LOG)
        code, out, _ = run_cli("run", "--year", "2026", log)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("SSH brute force from a single source", out)
        self.assertIn("Successful SSH login after a brute-force burst", out)
        self.assertIn("Direct root login over SSH", out)

    def test_clean_exit_zero(self):
        log = self.write("auth.log", "Nov 15 10:00:00 web01 sshd[1]: Accepted publickey for alice from 198.51.100.7 port 5 ssh2\n")
        code, out, _ = run_cli("run", "--year", "2026", log)
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("0 alert(s)", out)

    def test_json_output(self):
        log = self.write("auth.log", AUTH_LOG)
        code, out, _ = run_cli("run", "--json", "--year", "2026", log)
        doc = json.loads(out)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertEqual(doc["summary"]["alerts"], len(doc["alerts"]))
        seq = [a for a in doc["alerts"] if a["kind"] == "sequence"]
        self.assertEqual(seq[0]["level"], "critical")
        self.assertEqual(seq[0]["group"], {"SrcIp": "203.0.113.5"})
        self.assertIn("T1110.001", seq[0]["attack"]["techniques"])

    def test_sarif_output(self):
        log = self.write("auth.log", AUTH_LOG)
        code, out, _ = run_cli("run", "--sarif", "--year", "2026", log)
        doc = json.loads(out)
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "detectlite")
        ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        for res in run["results"]:
            self.assertEqual(ids[res["ruleIndex"]], res["ruleId"])
            self.assertGreaterEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_min_level_filter(self):
        log = self.write("auth.log", AUTH_LOG)
        _, out, _ = run_cli("run", "--json", "--min-level", "critical", "--year", "2026", log)
        levels = {a["level"] for a in json.loads(out)["alerts"]}
        self.assertEqual(levels, {"critical"})

    def test_tag_filter(self):
        log = self.write("auth.log", AUTH_LOG)
        _, out, _ = run_cli("run", "--json", "--tag", "attack.t1021*", "--year", "2026", log)
        titles = {a["rule_title"] for a in json.loads(out)["alerts"]}
        self.assertEqual(titles, {"Direct root login over SSH"})

    def test_logsource_filter(self):
        log = self.write("auth.log", AUTH_LOG)
        code, out, _ = run_cli("run", "--json", "--logsource", "category=webserver", "--year", "2026", log)
        self.assertEqual(code, EXIT_CLEAN)
        self.assertEqual(json.loads(out)["alerts"], [])

    def test_max_alerts(self):
        log = self.write("auth.log", AUTH_LOG)
        _, out, _ = run_cli("run", "--json", "--max-alerts", "1", "--year", "2026", log)
        doc = json.loads(out)
        self.assertEqual(len(doc["alerts"]), 1)
        self.assertTrue(doc["summary"]["truncated"])

    def test_custom_rules_and_jsonl(self):
        rules = self.write("rules/r.yml", RULE)
        log = self.write("p.jsonl", '{"CommandLine": "curl http://example.com"}\n{"CommandLine": "ls"}\n')
        code, out, _ = run_cli("run", "-r", rules, "--json", log)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertEqual(len(json.loads(out)["alerts"]), 1)

    def test_gzip_and_directory_input(self):
        rules = self.write("rules/r.yml", RULE)
        self.write("logs/a.jsonl.gz", gzip.compress(b'{"CommandLine": "curl x"}\n'), binary=True)
        self.write("logs/b.jsonl", '{"CommandLine": "curl y"}\n')
        code, out, _ = run_cli("run", "-r", rules, "--json", os.path.join(self.tmp, "logs"))
        alerts = json.loads(out)["alerts"]
        self.assertEqual([os.path.basename(a["source"]) for a in alerts], ["a.jsonl.gz", "b.jsonl"])

    def test_invalid_rules_are_fatal(self):
        rules = self.write("rules/bad.yml", "title: x\ndetection: {s: {A|bogus: 1}, condition: s}\n")
        log = self.write("p.jsonl", "{}\n")
        code, _, err = run_cli("run", "-r", rules, log)
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("unknown modifier", err)

    def test_skip_invalid_rules(self):
        self.write("rules/bad.yml", "title: x\ndetection: {s: {A|bogus: 1}, condition: s}\n")
        self.write("rules/good.yml", RULE)
        log = self.write("p.jsonl", '{"CommandLine": "curl"}\n')
        code, _, err = run_cli("run", "-r", os.path.join(self.tmp, "rules"), "--skip-invalid-rules", log)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("warning", err)

    def test_missing_log_file(self):
        code, _, err = run_cli("run", os.path.join(self.tmp, "nope.log"))
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("cannot access", err)

    def test_bad_format_choice(self):
        code, _, _ = run_cli("run", "--format", "evtx", "x")
        self.assertEqual(code, EXIT_ERROR)

    def test_bad_logsource_syntax(self):
        log = self.write("a.jsonl", "{}\n")
        code, _, err = run_cli("run", "--logsource", "product", log)
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("key=value", err)

    def test_output_file_written_atomically(self):
        log = self.write("auth.log", AUTH_LOG)
        dest = os.path.join(self.tmp, "report.json")
        code, out, _ = run_cli("run", "--json", "--year", "2026", "-o", dest, log)
        self.assertEqual(out, "")
        with open(dest, encoding="utf-8") as fh:
            self.assertIn("alerts", json.load(fh))
        self.assertEqual([f for f in os.listdir(self.tmp) if f.startswith(".detectlite-")], [])

    def test_control_characters_stripped_from_text(self):
        rules = self.write("rules/r.yml", RULE)
        log = self.write("p.jsonl", json.dumps({"CommandLine": "curl \x1b[31mred\x1b[0m\r‮evil"}) + "\n")
        _, out, _ = run_cli("run", "-r", rules, log)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\r", out)
        self.assertNotIn("‮", out)
        self.assertIn("\\x1b[31mred", out)

    def test_control_characters_in_file_name(self):
        rules = self.write("rules/r.yml", RULE)
        log = self.write("evil\x1b[2Jname.jsonl", '{"CommandLine": "curl x"}\n')
        code, out, _ = run_cli("run", "-r", rules, log)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertNotIn("\x1b", out)
        self.assertIn("evil\\x1b[2Jname.jsonl", out)

    def test_escape_sequence_in_rule_title_is_neutralised(self):
        rules = self.write("rules/r.yml", RULE.replace("title: Test curl rule", 'title: "Test \\e[31mcurl\\r rule"'))
        log = self.write("p.jsonl", '{"CommandLine": "curl x"}\n')
        for cmd in (("run", "-r", rules, log), ("list", "-r", rules), ("explain", "-r", rules, "curl")):
            with self.subTest(cmd=cmd[0]):
                _, out, _ = run_cli(*cmd)
                self.assertNotIn("\x1b", out)
                self.assertNotIn("\r", out)

    def test_csv_input_with_event_logsource(self):
        rules = self.write("rules/r.yml", RULE)
        log = self.write("p.csv", "time,CommandLine\n2026-11-15T10:00:01Z,curl x\n")
        code, out, _ = run_cli("run", "-r", rules, "--json", "--timestamp-field", "time",
                               "--event-logsource", "product=linux,category=process_creation", log)
        alert = json.loads(out)["alerts"][0]
        self.assertEqual(alert["timestamp"], "2026-11-15T10:00:01Z")
        code, out, _ = run_cli("run", "-r", rules, "--json", "--event-logsource", "product=windows", log)
        self.assertEqual((code, json.loads(out)["alerts"]), (EXIT_CLEAN, []))

    def test_huge_line_and_file_caps(self):
        rules = self.write("rules/r.yml", RULE)
        log = self.write("big.jsonl", '{"CommandLine": "curl ' + "x" * 200000 + '"}\n' + '{"CommandLine": "curl y"}\n' * 1000)
        code, out, _ = run_cli("run", "-r", rules, "--json", "--max-file-bytes", "210000", log)
        doc = json.loads(out)
        self.assertEqual(doc["summary"]["input"]["skipped_long_lines"], 1)
        self.assertEqual(doc["summary"]["input"]["truncated_files"], 1)
        self.assertLess(len(doc["alerts"]), 1000)

    def test_hostile_binary_log(self):
        log = self.write("junk.log", os.urandom(4096) + b"\n" * 3 + b"\x00" * 100, binary=True)
        code, _, _ = run_cli("run", "--format", "syslog", log)
        self.assertIn(code, (EXIT_CLEAN, EXIT_FINDINGS))

    def test_stdin_input(self):
        rules = self.write("rules/r.yml", RULE)
        proc = subprocess.run([sys.executable, "-m", "detectlite", "run", "-r", rules, "--json", "-"],
                              input=b'{"CommandLine": "curl x"}\n', capture_output=True, cwd=ROOT, timeout=60)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stdout)["alerts"][0]["source"], "-")


class OtherCommandTests(CliTestBase):
    def test_validate_bundled_clean(self):
        code, out, _ = run_cli("validate")
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("0 error(s), 0 warning(s)", out)

    def test_validate_findings(self):
        path = self.write("r.yml", "title: x\nlevel: severe\ndetection: {s: {A: 1}, f: {B: 1}, condition: s}\n")
        code, out, _ = run_cli("validate", path)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("DL021", out)
        self.assertIn("DL068", out)

    def test_validate_json(self):
        path = self.write("r.yml", RULE)
        code, out, _ = run_cli("validate", "--json", "-v", path)
        doc = json.loads(out)
        self.assertEqual(code, EXIT_CLEAN)
        self.assertEqual(doc["counts"]["error"], 0)

    def test_validate_bad_yaml(self):
        path = self.write("r.yml", "a: *alias\n")
        code, out, _ = run_cli("validate", path)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("aliases are not supported", out)

    def test_list(self):
        code, out, _ = run_cli("list")
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("SSH brute force from a single source", out)

    def test_list_json_filtered(self):
        code, out, _ = run_cli("list", "--json", "--logsource", "category=webserver")
        doc = json.loads(out)
        self.assertTrue(doc)
        self.assertTrue(all(r["logsource"].get("category") == "webserver" for r in doc))

    def test_explain_by_title(self):
        code, out, _ = run_cli("explain", "SSH password spraying")
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("T1110.003 Brute Force: Password Spraying", out)
        self.assertIn("at least 5 distinct values of 'User' per 'SrcIp' within 10m", out)
        self.assertIn("False positives:", out)

    def test_explain_sequence(self):
        code, out, _ = run_cli("explain", "Successful SSH login after a brute-force burst")
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("in this order for the same 'SrcIp' within 10m", out)

    def test_explain_json(self):
        code, out, _ = run_cli("explain", "--json", "Direct root login over SSH")
        self.assertEqual(json.loads(out)["level"], "high")

    def test_explain_unknown(self):
        code, _, err = run_cli("explain", "no such rule at all")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("no single rule", err)

    def test_attack_coverage(self):
        code, out, _ = run_cli("attack-coverage")
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("TA0006 Credential Access", out)

    def test_attack_coverage_json_and_markdown(self):
        _, out, _ = run_cli("attack-coverage", "--json")
        doc = json.loads(out)
        self.assertGreaterEqual(doc["techniques_covered"], 20)
        _, md, _ = run_cli("attack-coverage", "--markdown")
        self.assertTrue(md.startswith("| Tactic | Technique | Name | Rules |"))

    def test_test_command_bundled(self):
        code, out, _ = run_cli("test")
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn(" 0 failed", out)

    def test_test_command_failure(self):
        bad = RULE.replace("nomatch: [{CommandLine: ls}]", "nomatch: [{CommandLine: curl too}]")
        path = self.write("r.yml", bad)
        code, out, _ = run_cli("test", path)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("FAIL", out)

    def test_test_require_tests(self):
        path = self.write("r.yml", RULE.split("tests:")[0])
        self.assertEqual(run_cli("test", path)[0], EXIT_CLEAN)
        self.assertEqual(run_cli("test", "--require-tests", path)[0], EXIT_FINDINGS)

    def test_test_json(self):
        path = self.write("r.yml", RULE)
        code, out, _ = run_cli("test", "--json", path)
        self.assertEqual(json.loads(out)["passed"], 2)

    def test_no_command(self):
        self.assertEqual(run_cli()[0], EXIT_ERROR)

    def test_version(self):
        code, out, _ = run_cli("--version")
        self.assertEqual(code, 0)
        self.assertIn("detectlite 1.1.0", out)

    def test_python_m_entry_point(self):
        proc = subprocess.run([sys.executable, "-m", "detectlite", "validate"], capture_output=True, cwd=ROOT, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
