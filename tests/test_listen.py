"""A real datagram from a socket has to become a real alert.

The listener is the half of live collection that has no file to follow, so its
test is not "did the function get called": it binds a socket, sends the bytes a
sensor would send, and reads the alert the engine wrote. The messages are real
syslog lines, and the rules are the shipped ones.
"""
import json
import os
import socket
import tempfile
import unittest

from loghawk import rules as rules_mod
from loghawk.listen import SyslogListener, _split_messages, strip_pri
from loghawk.stream import Sensor, StreamRunner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FAILURE = ("<34>Oct 11 22:14:15 myhost sshd[1234]: Failed password for root "
           "from 10.0.0.5 port 22 ssh2")


def build(out_dir):
    rules = rules_mod.load_rules([os.path.join(ROOT, "rules")])
    return StreamRunner(rules, [Sensor("syslog", "", "syslog")], out_dir=out_dir)


def alerts_in(out_dir):
    path = os.path.join(out_dir, "alerts.jsonl")
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


class ListenerTests(unittest.TestCase):
    def test_pri_is_not_content(self):
        self.assertEqual(strip_pri("<34>Oct 11 22:14:15 host su: x"),
                         "Oct 11 22:14:15 host su: x")
        self.assertEqual(strip_pri("Oct 11 22:14:15 host su: x"), "Oct 11 22:14:15 host su: x")

    def test_octet_counted_framing(self):
        message = b"Oct 11 22:14:15 myhost sshd[1]: hello"
        framed = b"%d " % len(message) + message
        messages, rest = _split_messages(framed + b"12 half")
        self.assertEqual(messages, [message])
        self.assertEqual(rest, b"12 half")

    def test_newline_framing(self):
        messages, rest = _split_messages(b"one\ntwo\nthree")
        self.assertEqual(messages, [b"one", b"two"])
        self.assertEqual(rest, b"three")

    def test_a_udp_datagram_becomes_a_triaged_alert(self):
        with tempfile.TemporaryDirectory() as out_dir:
            runner = build(out_dir)
            listener = SyslogListener(runner, udp=("127.0.0.1", 0), sensor="syslog")
            port = listener.addresses()["udp"][1]
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                for _ in range(10):        # LH-AUTH-001 fires at eight from one source
                    client.sendto(FAILURE.encode(), ("127.0.0.1", port))
                counts = listener.serve(stop_after=0.4)
            finally:
                client.close()
                listener.close()
            self.assertEqual(counts["messages"], 10)
            self.assertEqual(counts["events"], 10)
            self.assertEqual(counts["unparsed"], 0)
            self.assertGreaterEqual(len(alerts_in(out_dir)), 1)
            self.assertTrue(alerts_in(out_dir)[0]["rule_id"].startswith("LH-AUTH"),
                            alerts_in(out_dir)[0]["rule_id"])

    def test_tcp_sensors_disagree_about_framing_and_both_work(self):
        with tempfile.TemporaryDirectory() as out_dir:
            runner = build(out_dir)
            listener = SyslogListener(runner, tcp=("127.0.0.1", 0))
            port = listener.addresses()["tcp"][1]
            newline = socket.create_connection(("127.0.0.1", port))
            counted = socket.create_connection(("127.0.0.1", port))
            try:
                newline.sendall(b"<34>Oct 11 22:14:15 hostA su: first\n"
                                b"<34>Oct 11 22:14:16 hostB su: second\n")
                message = b"<34>Oct 11 22:14:17 hostC su: third"
                counted.sendall(b"%d " % len(message) + message)
                counts = listener.serve(stop_after=0.4, max_messages=3)
            finally:
                newline.close()
                counted.close()
                listener.close()
            self.assertEqual(counts["messages"], 3)
            self.assertEqual(counts["events"], 3)

    def test_what_it_cannot_read_is_counted_not_swallowed(self):
        with tempfile.TemporaryDirectory() as out_dir:
            runner = build(out_dir)
            listener = SyslogListener(runner, udp=("127.0.0.1", 0))
            port = listener.addresses()["udp"][1]
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                client.sendto(b"", ("127.0.0.1", port))
                client.sendto(b"<34>   ", ("127.0.0.1", port))
                counts = listener.serve(stop_after=0.4)
            finally:
                client.close()
                listener.close()
            self.assertEqual(counts["messages"], 2)
            self.assertEqual(counts["events"], 0)
            self.assertEqual(counts["empty"] + counts["unparsed"], 2)

    def test_a_connection_past_the_cap_is_refused(self):
        with tempfile.TemporaryDirectory() as out_dir:
            runner = build(out_dir)
            listener = SyslogListener(runner, tcp=("127.0.0.1", 0), max_clients=1)
            port = listener.addresses()["tcp"][1]
            first = socket.create_connection(("127.0.0.1", port))
            second = socket.create_connection(("127.0.0.1", port))
            try:
                listener.poll(timeout=0.2)
                listener.poll(timeout=0.2)
                self.assertEqual(listener.counts["clients"], 1)
                self.assertEqual(listener.counts["clients_refused"], 1)
            finally:
                first.close()
                second.close()
                listener.close()


if __name__ == "__main__":
    unittest.main()
