"""The auditd reader fills the process fields, and refuses what it cannot fill.

Linux process creation arrives as auditd records. The rules written for it are Sigma's
linux/process_creation set, and they match on Image, CommandLine and User - names this
engine already uses on the Windows side, which is why most of those rules convert with no
new fields at all. What this holds is the part that makes that true rather than hopeful:
the reader fills those names from a real record, an event without a field never matches a
condition on it, and a Linux category this engine does not read is still refused by name.

The lines in tests/fixtures/auditd-proctitle.txt are four records copied unchanged from the
public Splunk attack_data capture for T1003.008 (linux_auditd_access_credential.log, listed
in datasets/manifest.json): a process reading /etc/shadow, hex-encoded as auditd writes it.
"""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "auditd-proctitle.txt")


def importer():
    path = os.path.join(ROOT, "scripts", "import_sigma.py")
    spec = importlib.util.spec_from_file_location("import_sigma", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rule(detection, category="process_creation"):
    return {
        "title": "test rule",
        "id": "00000000-0000-4000-8000-00000000c001",
        "logsource": {"product": "linux", "category": category},
        "detection": detection,
        "level": "low",
    }


class AuditdReaderTests(unittest.TestCase):
    def test_a_real_record_fills_the_process_fields(self):
        from loghawk.parsers import parse_file

        events = list(parse_file(FIXTURE))
        self.assertTrue(events, "the fixture produced no events")
        created = [event for event in events if event.event_type == "process_create"]
        self.assertTrue(created, "the fixture produced no process creation event")
        names = {event.fields.get("process_name") for event in created}
        self.assertIn("cat", names, "the reader did not name the binary from the record")
        self.assertIn("sudo", names)
        commands = {event.fields.get("command_line") for event in created}
        self.assertIn("sudo cat /etc/shadow", commands,
                      "the reader did not join the argv values into a command line")

    def test_a_linux_process_rule_converts_to_the_auditd_source(self):
        converted = importer().convert(rule({
            "selection": {"Image|endswith": "/cat", "CommandLine|contains": "/etc/shadow"},
            "condition": "selection"}))
        self.assertEqual(["auditd"], converted["source"])
        self.assertEqual({"process_name:endswith": "/cat",
                          "command_line:contains": "/etc/shadow"}, converted["match"])

    def test_a_linux_category_this_engine_does_not_read_is_still_refused(self):
        sigma = importer()
        with self.assertRaises(sigma.Refused) as raised:
            sigma.convert(rule({"selection": {"Image": "/cat"}, "condition": "selection"},
                               category="file_event"))
        self.assertIn("log source linux/file_event", raised.exception.reason)


class NoSilentMatchTests(unittest.TestCase):
    def test_an_event_without_the_field_does_not_match(self):
        from loghawk.rules import matches

        spec = {"command_line:contains": "/etc/shadow"}
        self.assertFalse(matches({"process_name": "/bin/cat"}, spec),
                         "an event with no command_line matched a condition on it")
        self.assertTrue(matches({"process_name": "/bin/cat",
                                 "command_line": "cat /etc/shadow"}, spec))


if __name__ == "__main__":
    unittest.main()


class RecordGroupingTests(unittest.TestCase):
    """An audit id's arguments belong to that audit id and to nothing else.

    auditd writes the SYSCALL record before the EXECVE record that carries the
    arguments, so a reader that keeps the last argv it saw gives every process
    the arguments of the process recorded before it. On the public benign
    capture that showed up as a chmod event whose command line was somebody
    else's ``mkdir``, which is how a rule about chmod ends up firing on mkdir.
    """

    def _parse(self, lines):
        import tempfile

        from loghawk.parsers import parse_file

        handle = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        handle.write("\n".join(lines) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return list(parse_file(handle.name, fmt="auditd"))

    def test_a_syscall_does_not_borrow_the_arguments_of_the_record_before_it(self):
        events = self._parse([
            'type=SYSCALL msg=audit(1723042099.100:1): arch=c000003e syscall=59 success=yes '
            'exit=0 comm="mkdir" exe="/usr/bin/mkdir" key="exec"',
            'type=EXECVE msg=audit(1723042099.100:1): argc=3 a0="mkdir" a1="-p" a2="/tmp/x"',
            'type=SYSCALL msg=audit(1723042099.100:2): arch=c000003e syscall=59 success=yes '
            'exit=0 comm="chmod" exe="/usr/bin/chmod" key="exec"',
        ])
        by_name = {event.fields["process_name"]: event for event in events}
        self.assertEqual("mkdir -p /tmp/x", by_name["/usr/bin/mkdir"].fields["command_line"])
        self.assertEqual("", by_name["/usr/bin/chmod"].fields["command_line"],
                         "a syscall with no argument record of its own took another id's argv")

    def test_one_audit_id_becomes_one_event_holding_both_records(self):
        events = self._parse([
            'type=SYSCALL msg=audit(1723042099.100:7): arch=c000003e syscall=59 success=yes '
            'exit=0 comm="cat" exe="/bin/cat" key="exec"',
            'type=EXECVE msg=audit(1723042099.100:7): argc=2 a0="cat" a1="/etc/hosts"',
        ])
        self.assertEqual(1, len(events), "the records of one audit id became separate events")
        self.assertEqual("/bin/cat", events[0].fields["process_name"])
        self.assertEqual("cat /etc/hosts", events[0].fields["command_line"])
        self.assertEqual("process_create", events[0].event_type)

    def test_a_command_line_split_across_execve_records_is_assembled_in_order(self):
        args = ["tar", "-czf", "/tmp/out.tgz", "/etc", "/var/log", "--exclude=/var/log/lastlog",
                "--warning=no-file-changed", "--ignore-failed-read", "-C", "/"]
        first = 'type=EXECVE msg=audit(1723042099.100:9): argc=10 ' + " ".join(
            'a%d="%s"' % (i, value) for i, value in enumerate(args[:4]))
        second = 'type=EXECVE msg=audit(1723042099.100:9): ' + " ".join(
            'a%d="%s"' % (i, value) for i, value in enumerate(args[4:7], start=4))
        third = 'type=EXECVE msg=audit(1723042099.100:9): ' + " ".join(
            'a%d="%s"' % (i, value) for i, value in enumerate(args[7:], start=7))
        events = self._parse([
            'type=SYSCALL msg=audit(1723042099.100:9): arch=c000003e syscall=59 success=yes '
            'exit=0 comm="tar" exe="/usr/bin/tar" key="exec"',
            first, second, third,
        ])
        self.assertEqual(1, len(events), "the split EXECVE records did not become one event")
        self.assertEqual(" ".join(args), events[0].fields["command_line"],
                         "the argument list was not assembled across every EXECVE record")

    def test_the_executed_argv_wins_over_a_rewritten_proctitle(self):
        argv = 'type=EXECVE msg=audit(1723042099.100:11): argc=2 a0="curl" a1="-o"'
        title = "proctitle=" + "68696464656E002D6F002F746D70".replace("", "")
        events = self._parse([
            'type=SYSCALL msg=audit(1723042099.100:11): arch=c000003e syscall=59 success=yes '
            'exit=0 comm="curl" exe="/usr/bin/curl" key="exec"',
            argv,
            "type=PROCTITLE msg=audit(1723042099.100:11): " + title,
        ])
        self.assertEqual(1, len(events))
        self.assertEqual("curl -o", events[0].fields["command_line"],
                         "the rewritten proctitle replaced the argv that was executed")


class AusearchEnvelopeTests(unittest.TestCase):
    """A capture rewritten by ausearch -i must parse, not disappear.

    The epoch envelope is not the only one in circulation: ausearch and some
    capture pipelines write a wall-clock stamp instead,
    ``audit(10/31/26 10:44:53.481:2000345)``. The public Linux enumeration
    capture is in that shape, and a reader that only knows the epoch form returns
    zero events for ninety-five lines of real activity - a silent drop, not an
    error, which is the worst way to lose a file.
    """

    def _parse(self, lines):
        import tempfile

        from loghawk.parsers import parse_file

        handle = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        handle.write("\n".join(lines) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return list(parse_file(handle.name, fmt="auditd"))

    def test_a_wall_clock_envelope_is_read_and_grouped(self):
        events = self._parse([
            "type=EXECVE msg=audit(10/31/26 10:44:53.481:2000345) : argc=2 "
            "a0=/usr/bin/locale-check a1=C.UTF-8",
            "type=EXECVE msg=audit(10/31/26 10:44:53.485:2000346) : argc=1 a0=locale",
        ])
        self.assertEqual(2, len(events), "the wall-clock envelope produced no events")
        self.assertEqual("2000345", events[0].fields["audit_id"])
        self.assertEqual("/usr/bin/locale-check", events[0].fields["process_name"])
        self.assertEqual("/usr/bin/locale-check C.UTF-8", events[0].fields["command_line"])
        self.assertEqual("process_create", events[0].event_type)
        self.assertIsNotNone(events[0].ts, "the wall-clock stamp was not turned into a time")

    def test_a_syscall_that_is_not_an_exec_is_not_a_process_creation(self):
        rename = ('type=SYSCALL msg=audit(1722942252.642:3108): arch=c000003e syscall=82 '
                  'success=yes exit=0 comm="crontab" exe="/usr/bin/crontab" key="cron"')
        exec_ = ('type=SYSCALL msg=audit(1723035666.627:3663): arch=c000003e syscall=59 '
                 'success=yes exit=0 comm="lsmod" exe="/usr/sbin/lsmod" key="exec"')
        events = self._parse([rename, exec_])
        kinds = {event.fields["syscall"]: event.event_type for event in events}
        self.assertEqual("audit_event", kinds["82"],
                         "a rename was published as a process creation")
        self.assertEqual("process_create", kinds["59"])

    def test_the_record_s_pid_and_parent_pid_are_carried(self):
        events = self._parse([
            'type=SYSCALL msg=audit(1723042099.100:21): arch=c000003e syscall=59 success=yes '
            'exit=0 ppid=1300 pid=1301 comm="lsmod" exe="/usr/sbin/lsmod" key="exec"',
        ])
        self.assertEqual("1301", events[0].fields["pid"])
        self.assertEqual("1300", events[0].fields["ppid"])
