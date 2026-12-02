"""Tests for log readers, text parsers and timestamp normalisation."""

import gzip
import json
import os
import shutil
import tempfile
import unittest

from detectlite.events import (LogInputError, ReadStats, YearTracker, format_ts, guess_format, iter_log_files,
                               parse_auth_line, parse_nginx_line, parse_syslog_line, parse_timestamp, read_events,
                               sniff_format)

T0 = 1794736801.0  # 2026-11-15T10:00:01Z


class TempDirMixin:
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="detectlite-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name, data, mode="w"):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if mode == "wb":
            with open(path, "wb") as fh:
                fh.write(data)
        else:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(data)
        return path


class TimestampTests(unittest.TestCase):
    def test_iso_z(self):
        self.assertEqual(parse_timestamp("2026-11-15T10:00:01Z"), T0)

    def test_iso_offset(self):
        self.assertEqual(parse_timestamp("2026-11-15T12:00:01+02:00"), T0)

    def test_iso_space_and_fraction(self):
        self.assertAlmostEqual(parse_timestamp("2026-11-15 10:00:01.250"), T0 + 0.25)

    def test_iso_compact_offset(self):
        self.assertEqual(parse_timestamp("2026-11-15T05:00:01-0500"), T0)

    def test_date_only(self):
        self.assertEqual(parse_timestamp("2026-11-15"), T0 - 36001)

    def test_epoch_seconds_and_millis(self):
        self.assertEqual(parse_timestamp(T0), T0)
        self.assertEqual(parse_timestamp(int(T0 * 1000)), T0)
        self.assertEqual(parse_timestamp(str(int(T0))), T0)

    def test_syslog_with_year(self):
        self.assertEqual(parse_timestamp("Nov 15 10:00:01", YearTracker(2026)), T0)

    def test_syslog_single_digit_day(self):
        self.assertIsNotNone(parse_timestamp("Nov  5 10:00:01", YearTracker(2026)))

    def test_clf(self):
        self.assertEqual(parse_timestamp("15/Nov/2026:10:00:01 +0000"), T0)

    def test_invalid_values(self):
        for v in ("2026-13-45T99:99:99Z", "Foo 15 10:00:01", "garbage", "", None, True, [], "x" * 100, -5, float("nan")):
            with self.subTest(v=v):
                self.assertIsNone(parse_timestamp(v))

    def test_year_rollover(self):
        years = YearTracker(2025)
        dec = parse_timestamp("Dec 31 23:59:59", years)
        jan = parse_timestamp("Jan  1 00:00:01", years)
        self.assertEqual(years.year, 2026)
        self.assertLess(dec, jan)

    def test_format_ts(self):
        self.assertEqual(format_ts(T0), "2026-11-15T10:00:01Z")
        self.assertEqual(format_ts(T0 + 0.5), "2026-11-15T10:00:01.500Z")
        self.assertIsNone(format_ts(None))


class SyslogParserTests(unittest.TestCase):
    def test_bsd_syslog(self):
        fields, ts = parse_syslog_line("Nov 15 10:00:01 web01 cron[42]: (root) CMD (run-parts)", YearTracker(2026))
        self.assertEqual((fields["Hostname"], fields["Program"], fields["Pid"]), ("web01", "cron", 42))
        self.assertEqual(fields["Message"], "(root) CMD (run-parts)")
        self.assertEqual(ts, T0)

    def test_rfc3339_syslog(self):
        fields, ts = parse_syslog_line("2026-11-15T10:00:01.000000+00:00 web01 kernel: hello")
        self.assertEqual(fields["Program"], "kernel")
        self.assertEqual(ts, T0)

    def test_priority_prefix(self):
        fields, _ = parse_syslog_line("<34>Nov 15 10:00:01 web01 su: x", YearTracker(2026))
        self.assertEqual((fields["Facility"], fields["Severity"]), (4, 2))

    def test_not_syslog(self):
        self.assertIsNone(parse_syslog_line("just some text"))


class AuthParserTests(unittest.TestCase):
    def parse(self, msg, prog="sshd[1]"):
        fields, _ = parse_auth_line(f"Nov 15 10:00:01 host {prog}: {msg}", YearTracker(2026))
        return fields

    def test_failed_password(self):
        f = self.parse("Failed password for root from 203.0.113.5 port 40001 ssh2")
        self.assertEqual((f["EventType"], f["User"], f["SrcIp"], f["SrcPort"]), ("ssh_failed_password", "root", "203.0.113.5", 40001))
        self.assertFalse(f["InvalidUser"])

    def test_failed_password_invalid_user(self):
        f = self.parse("Failed password for invalid user admin from 203.0.113.5 port 40002 ssh2")
        self.assertEqual((f["User"], f["InvalidUser"]), ("admin", True))

    def test_failed_publickey(self):
        self.assertEqual(self.parse("Failed publickey for git from 203.0.113.5 port 1 ssh2")["EventType"], "ssh_failed_publickey")

    def test_accepted(self):
        f = self.parse("Accepted publickey for alice from 198.51.100.7 port 51515 ssh2: ED25519 SHA256:abc")
        self.assertEqual((f["EventType"], f["AuthMethod"], f["User"]), ("ssh_accepted", "publickey", "alice"))

    def test_invalid_user(self):
        f = self.parse("Invalid user oracle from 203.0.113.9 port 50000")
        self.assertEqual((f["EventType"], f["User"], f["SrcIp"]), ("ssh_invalid_user", "oracle", "203.0.113.9"))

    def test_max_auth(self):
        f = self.parse("error: maximum authentication attempts exceeded for root from 203.0.113.9 port 22 ssh2 [preauth]")
        self.assertEqual(f["EventType"], "ssh_max_auth_exceeded")

    def test_pam_failure(self):
        f = self.parse("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root")
        self.assertEqual((f["EventType"], f["SrcIp"], f["User"]), ("ssh_auth_failure", "203.0.113.9", "root"))

    def test_preauth_disconnect(self):
        f = self.parse("Connection closed by authenticating user root 203.0.113.9 port 4000 [preauth]")
        self.assertEqual((f["EventType"], f["User"]), ("ssh_preauth_disconnect", "root"))

    def test_sudo_command(self):
        f = self.parse("   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/sh -c 'a ; b'", "sudo")
        self.assertEqual((f["EventType"], f["User"], f["TargetUser"]), ("sudo_command", "alice", "root"))
        self.assertEqual(f["CommandLine"], "/bin/sh -c 'a ; b'")
        self.assertEqual(f["Pwd"], "/home/alice")

    def test_sudo_not_in_sudoers(self):
        f = self.parse("www-data : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash", "sudo")
        self.assertEqual(f["EventType"], "sudo_not_in_sudoers")

    def test_sudo_incorrect_password(self):
        f = self.parse("alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", "sudo")
        self.assertEqual(f["EventType"], "sudo_auth_failure")

    def test_su_failed_and_session(self):
        self.assertEqual(self.parse("FAILED SU (to root) alice on pts/0", "su[9]")["EventType"], "su_failed")
        f = self.parse("pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)", "su[9]")
        self.assertEqual((f["EventType"], f["TargetUser"], f["User"]), ("su_session", "root", "alice"))

    def test_account_events(self):
        f = self.parse("new user: name=backup2, UID=1001, GID=1001, home=/home/backup2, shell=/bin/bash", "useradd[5]")
        self.assertEqual((f["EventType"], f["TargetUser"], f["Shell"]), ("user_added", "backup2", "/bin/bash"))
        f = self.parse("add 'eve' to group 'sudo'", "usermod[6]")
        self.assertEqual((f["EventType"], f["Group"]), ("user_group_added", "sudo"))
        f = self.parse("pam_unix(passwd:chauthtok): password changed for bob", "passwd[7]")
        self.assertEqual(f["EventType"], "password_changed")

    def test_unknown_message_keeps_syslog_fields(self):
        f = self.parse("Server listening on 0.0.0.0 port 22.")
        self.assertNotIn("EventType", f)
        self.assertEqual(f["Program"], "sshd")


class NginxParserTests(unittest.TestCase):
    LINE = ('203.0.113.33 - bob [15/Nov/2026:10:00:01 +0000] "GET /a/..%2f..%2fetc%2fpasswd?x=1 HTTP/1.1" 404 153 '
            '"https://example.com/" "Mozilla/5.0 \\x22quoted\\x22"')

    def test_combined_fields(self):
        f, ts = parse_nginx_line(self.LINE)
        self.assertEqual((f["SrcIp"], f["Method"], f["Status"], f["Bytes"]), ("203.0.113.33", "GET", 404, 153))
        self.assertEqual(f["RemoteUser"], "bob")
        self.assertEqual(f["Referer"], "https://example.com/")
        self.assertEqual(ts, T0)

    def test_path_decoding(self):
        f, _ = parse_nginx_line(self.LINE)
        self.assertEqual(f["UriPath"], "/a/..%2f..%2fetc%2fpasswd")
        self.assertEqual(f["Query"], "x=1")
        self.assertEqual(f["PathDecoded"], "/a/../../etc/passwd?x=1")

    def test_double_encoding_decoded(self):
        f, _ = parse_nginx_line('203.0.113.1 - - [15/Nov/2026:10:00:01 +0000] "GET /%252e%252e/x HTTP/1.1" 400 0 "-" "-"')
        self.assertEqual(f["PathDecoded"], "/../x")
        self.assertEqual(f["UserAgent"], "")

    def test_escaped_user_agent(self):
        f, _ = parse_nginx_line(self.LINE)
        self.assertEqual(f["UserAgent"], 'Mozilla/5.0 "quoted"')

    def test_garbage_request_line(self):
        f, _ = parse_nginx_line('203.0.113.1 - - [15/Nov/2026:10:00:01 +0000] "\\x16\\x03\\x01" 400 0 "-" "-"')
        self.assertEqual(f["Method"], "")
        self.assertEqual(f["Status"], 400)

    def test_common_log_format(self):
        f, _ = parse_nginx_line('203.0.113.1 - - [15/Nov/2026:10:00:01 +0000] "GET / HTTP/1.0" 200 -')
        self.assertEqual((f["Bytes"], f["Path"]), (0, "/"))
        self.assertNotIn("UserAgent", f)

    def test_not_access_log(self):
        self.assertIsNone(parse_nginx_line("Nov 15 10:00:01 host sshd[1]: hi"))


class ReaderTests(TempDirMixin, unittest.TestCase):
    def events(self, path, fmt="auto", **kw):
        stats = ReadStats()
        return list(read_events(path, fmt, stats=stats, **kw)), stats

    def test_jsonl(self):
        p = self.write("a.jsonl", '{"a": 1, "timestamp": "2026-11-15T10:00:01Z"}\n\nnot json\n[1]\n{"b": 2}\n')
        evs, stats = self.events(p)
        self.assertEqual([e.fields for e in evs], [{"a": 1, "timestamp": "2026-11-15T10:00:01Z"}, {"b": 2}])
        self.assertEqual(evs[0].ts, T0)
        self.assertEqual(evs[1].line, 5)
        self.assertEqual(stats.skipped_unparsed, 2)

    def test_json_array(self):
        p = self.write("a.json", json.dumps([{"a": 1}, 2, {"b": 2}]))
        evs, stats = self.events(p)
        self.assertEqual(len(evs), 2)
        self.assertEqual(stats.skipped_unparsed, 1)

    def test_json_extension_with_lines_content(self):
        p = self.write("a.json", '{"a": 1}\n{"a": 2}\n')
        self.assertEqual(len(self.events(p)[0]), 2)

    def test_json_array_invalid(self):
        p = self.write("bad.json", "[{")
        evs, stats = self.events(p)
        self.assertEqual(evs, [])
        self.assertTrue(stats.warnings)

    def test_deeply_nested_json_does_not_crash(self):
        p = self.write("deep.jsonl", "[" * 100000 + "]" * 100000 + "\n")
        evs, stats = self.events(p, max_line_bytes=1 << 20)
        self.assertEqual(evs, [])

    def test_csv(self):
        p = self.write("a.csv", "﻿timestamp,User,CommandLine\n2026-11-15T10:00:01Z,alice,\"curl x, y\"\n,bob\n")
        evs, _ = self.events(p)
        self.assertEqual(evs[0].fields["CommandLine"], "curl x, y")
        self.assertEqual(evs[0].ts, T0)
        self.assertEqual(evs[1].fields, {"timestamp": "", "User": "bob"})

    def test_csv_duplicate_and_empty_headers(self):
        p = self.write("h.csv", "a,a,\n1,2,3\n")
        evs, _ = self.events(p)
        self.assertEqual(evs[0].fields, {"a": "1", "a_": "2", "column_3": "3"})

    def test_auth_format_with_logsource(self):
        p = self.write("auth.log", "Nov 15 10:00:01 h sshd[1]: Invalid user x from 203.0.113.1 port 2\nnoise\n")
        evs, stats = self.events(p, year=2026)
        self.assertEqual(evs[0].logsource, {"product": "linux", "service": "auth"})
        self.assertEqual(evs[0].ts, T0)
        self.assertEqual(stats.skipped_unparsed, 1)

    def test_gzip_input(self):
        data = gzip.compress(b'{"a": 1}\n{"a": 2}\n')
        p = self.write("x.jsonl.gz", data, "wb")
        self.assertEqual(len(self.events(p)[0]), 2)

    def test_gzip_magic_without_extension(self):
        p = self.write("x.jsonl", gzip.compress(b'{"a": 1}\n'), "wb")
        self.assertEqual(len(self.events(p)[0]), 1)

    def test_corrupt_gzip(self):
        p = self.write("bad.jsonl.gz", b"\x1f\x8b\x08\x00garbage-garbage", "wb")
        evs, stats = self.events(p)
        self.assertEqual(evs, [])
        self.assertTrue(stats.warnings)

    def test_gzip_bomb_is_capped(self):
        p = self.write("bomb.jsonl.gz", gzip.compress(b'{"a": 1}\n' * 200000), "wb")
        evs, stats = self.events(p, max_file_bytes=10000)
        self.assertLess(len(evs), 2000)
        self.assertEqual(stats.truncated_files, 1)

    def test_partial_last_line_at_cap_is_dropped(self):
        p = self.write("cut.log", "Nov 15 10:00:01 h app: first\nNov 15 10:00:02 h app: second line that is cut\n")
        evs, stats = self.events(p, "syslog", year=2026, max_file_bytes=40)
        self.assertEqual([e.fields["Message"] for e in evs], ["first"])
        self.assertEqual(stats.truncated_files, 1)

    def test_exact_size_file_not_truncated(self):
        data = "Nov 15 10:00:01 h app: only\n"
        p = self.write("exact.log", data)
        evs, stats = self.events(p, "syslog", year=2026, max_file_bytes=len(data))
        self.assertEqual((len(evs), stats.truncated_files), (1, 0))

    def test_long_line_skipped(self):
        p = self.write("l.jsonl", '{"a": "' + "x" * 5000 + '"}\n{"b": 1}\n')
        evs, stats = self.events(p, max_line_bytes=1000)
        self.assertEqual([e.fields for e in evs], [{"b": 1}])
        self.assertEqual(stats.skipped_long, 1)

    def test_binary_and_bad_encoding(self):
        p = self.write("b.log", b"\x00\x01\x02\xff\xfe\nNov 15 10:00:01 h app: caf\xe9\n", "wb")
        evs, _ = self.events(p, "syslog", year=2026)
        self.assertEqual(len(evs), 1)
        self.assertIn("�", evs[0].fields["Message"])

    def test_unknown_format(self):
        p = self.write("a.jsonl", "{}\n")
        with self.assertRaises(LogInputError):
            list(read_events(p, "evtx"))

    def test_timestamp_field_override(self):
        p = self.write("t.jsonl", '{"when": "2026-11-15T10:00:01Z", "timestamp": "bogus"}\n')
        evs, _ = self.events(p, ts_field="when")
        self.assertEqual(evs[0].ts, T0)

    def test_event_logsource_override(self):
        p = self.write("t.jsonl", '{"a": 1}\n')
        evs, _ = self.events(p, logsource={"category": "process_creation"})
        self.assertEqual(evs[0].logsource, {"category": "process_creation"})

    def test_guess_format(self):
        self.assertEqual(guess_format("/x/auth.log.1"), "auth")
        self.assertEqual(guess_format("secure"), "auth")
        self.assertEqual(guess_format("access.log.gz"), "nginx")
        self.assertEqual(guess_format("e.ndjson"), "jsonl")
        self.assertEqual(guess_format("e.csv"), "csv")
        self.assertEqual(guess_format("messages"), "syslog")


AUTH_LINES = ("Nov 15 10:00:01 web01 sshd[1301]: Failed password for root from 203.0.113.5 port 40000 ssh2\n"
              "Nov 15 10:00:02 web01 sshd[1302]: Failed password for root from 203.0.113.5 port 40001 ssh2\n")
NGINX_LINE = '203.0.113.9 - - [15/Nov/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 404 153 "-" "curl/8.0"\n'


class JournalAndRfc5424Tests(TempDirMixin, unittest.TestCase):
    def test_rfc5424_line(self):
        for sd in ("-", '[ex@1 a="b \\] c"][y k="v"]'):
            fields, ts = parse_auth_line("<34>1 2026-11-15T10:00:01Z web01 sshd 1301 - %s Failed password for root from 203.0.113.5 port 40000 ssh2" % sd)
            self.assertEqual(ts, T0)
            self.assertEqual((fields["Program"], fields["Pid"], fields["Severity"]), ("sshd", 1301, 2))
            self.assertEqual((fields["EventType"], fields["SrcIp"]), ("ssh_failed_password", "203.0.113.5"))
        self.assertEqual(parse_syslog_line("<13>1 2026-11-15T10:00:01Z h app - - -")[0]["Message"], "")

    def journal(self, **kw):
        rec = {"MESSAGE": "Failed password for root from 203.0.113.5 port 40000 ssh2", "SYSLOG_IDENTIFIER": "sshd-session",
               "_HOSTNAME": "web01", "_PID": "1301", "__REALTIME_TIMESTAMP": "1794736801000000"}
        rec.update(kw)
        return json.dumps(rec) + "\n"

    def test_journalctl_json(self):
        p = self.write("j.jsonl", self.journal() + self.journal(SYSLOG_IDENTIFIER="cron", MESSAGE="job") + self.journal(MESSAGE=list(b"Failed \xff")))
        evs = list(read_events(p))
        self.assertEqual(evs[0].ts, T0)
        self.assertEqual(evs[0].logsource, {"product": "linux", "service": "auth"})
        self.assertEqual((evs[0].fields["EventType"], evs[0].fields["SrcIp"], evs[0].fields["Pid"]), ("ssh_failed_password", "203.0.113.5", 1301))
        self.assertEqual(evs[1].logsource["service"], "syslog")
        self.assertTrue(evs[2].fields["Message"].startswith("Failed"))

    def test_explicit_logsource_leaves_journal_records_alone(self):
        p = self.write("j.jsonl", self.journal())
        ev = list(read_events(p, logsource={"product": "x"}))[0]
        self.assertEqual(ev.logsource, {"product": "x"})
        self.assertNotIn("EventType", ev.fields)

    def test_openssh_9_8_process_names_are_sniffed_as_auth(self):
        self.assertEqual(sniff_format(AUTH_LINES.replace("sshd[", "sshd-session[").encode()), "auth")


class SniffTests(TempDirMixin, unittest.TestCase):
    def test_sniff_known_formats(self):
        self.assertEqual(sniff_format(b'{"a": 1}\n'), "jsonl")
        self.assertEqual(sniff_format(b'\xef\xbb\xbf  [{"a": 1}]'), "json")
        self.assertEqual(sniff_format(AUTH_LINES.encode()), "auth")
        self.assertEqual(sniff_format(b"Nov 15 10:00:01 web01 cron[22]: (root) CMD (run-parts /etc/cron.hourly)\n" * 2), "syslog")
        self.assertEqual(sniff_format(NGINX_LINE.encode() * 3), "nginx")
        self.assertEqual(sniff_format(b"time,user,cmd\n1,root,ls\n2,bob,id\n"), "csv")
        self.assertIsNone(sniff_format(b""))
        self.assertIsNone(sniff_format(b"hello there\nnothing to see\n"))

    def test_unhinted_file_name_uses_content(self):
        p = self.write("today.log", AUTH_LINES)
        evs = list(read_events(p, "auto", year=2026))
        self.assertEqual(evs[0].logsource.get("service"), "auth")
        self.assertEqual(evs[0].fields.get("EventType"), "ssh_failed_password")

    def test_file_name_still_wins_when_it_says_something(self):
        p = self.write("syslog", AUTH_LINES)
        evs = list(read_events(p, "auto", year=2026))
        self.assertEqual(evs[0].logsource.get("service"), "syslog")

    def test_stdin_is_sniffed(self):
        import io
        import sys
        from unittest import mock
        fake = mock.Mock()
        fake.buffer = io.BufferedReader(io.BytesIO(AUTH_LINES.encode()))
        with mock.patch.object(sys, "stdin", fake):
            evs = list(read_events("-", "auto", year=2026))
        self.assertEqual(len(evs), 2)
        self.assertEqual(evs[0].fields.get("EventType"), "ssh_failed_password")

    def test_unreadable_content_warns(self):
        p = self.write("x.log", "\x01\x02 garbage\nmore garbage\n")
        stats = ReadStats()
        self.assertEqual(list(read_events(p, "auto", stats=stats)), [])
        self.assertTrue(any("could be read as" in w for w in stats.warnings), stats.warnings)

    def test_no_warning_when_events_were_read(self):
        p = self.write("today.log", AUTH_LINES)
        stats = ReadStats()
        list(read_events(p, "auto", stats=stats, year=2026))
        self.assertFalse(any("could be read as" in w for w in stats.warnings))


class LogDiscoveryTests(TempDirMixin, unittest.TestCase):
    def test_directory_walk_sorted_and_skips_symlinks(self):
        self.write("b.log", "x\n")
        self.write("a/c.log", "x\n")
        self.write(".hidden", "x\n")
        target = self.write("outside/secret.log", "x\n")
        try:
            os.symlink(target, os.path.join(self.tmp, "link.log"))
        except (OSError, NotImplementedError):  # pragma: no cover - platform without symlinks
            self.skipTest("symlinks unavailable")
        stats = ReadStats()
        files = iter_log_files([self.tmp], stats)
        names = [os.path.relpath(f, self.tmp) for f in files]
        self.assertEqual(names, sorted(names))
        self.assertNotIn("link.log", names)
        self.assertNotIn(".hidden", names)
        self.assertTrue(any("symlink" in w for w in stats.warnings))

    def test_missing_path(self):
        with self.assertRaises(LogInputError):
            iter_log_files([os.path.join(self.tmp, "nope")], ReadStats())


if __name__ == "__main__":
    unittest.main()
