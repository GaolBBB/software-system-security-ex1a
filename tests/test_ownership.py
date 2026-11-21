"""Regression tests for time-bounded, directed process attribution."""

import unittest

from sniffer.ownership import OwnerTracker, _parse_lsof


V4 = ("127.0.0.1", 30999)
PEER = ("127.0.0.1", 8080)


def packet(source, target, ts, proto="TCP"):
    return {"ts": ts, "src": source[0], "sport": source[1], "dst": target[0],
            "dport": target[1], "protocols": [proto]}


class OwnerTests(unittest.TestCase):
    def setUp(self):
        self.tracker = OwnerTracker()
        self.owner = (V4, PEER, 41, "client", "socket1", "")
        self.server = (PEER, V4, 42, "server", "socket2", "")

    def sample(self, t, *entries):
        self.tracker._record(set(entries), t, t + .01)

    def owners(self, t, src=V4, dst=PEER):
        return {(v["pid"], v["side"]) for v in self.tracker.owners(packet(src, dst, t))}

    def test_two_sides_and_history_after_stop(self):
        self.sample(100., self.owner, self.server)
        self.assertEqual(self.owners(100.1), set())
        self.sample(100.2, self.owner, self.server)
        self.sample(100.4, self.owner, self.server)
        self.tracker.stop()
        self.assertEqual(self.owners(100.21), {(41, "src"), (42, "dst")})
        self.assertEqual(self.owners(100.21, PEER, V4), {(41, "dst"), (42, "src")})
        self.assertEqual(self.owners(100.45), set())
        self.assertEqual(self.tracker.owners(packet(V4, PEER, 100.21, "UDP")), [])

    def test_port_reuse_pid_change_and_unknown_near_boundary(self):
        self.sample(100., self.owner)
        self.sample(100.2, self.owner)
        new_owner = (V4, PEER, 52, "second-client", "socket3", "")
        self.sample(100.4, new_owner)
        self.sample(100.6, new_owner)
        self.assertEqual(self.owners(100.1), {(41, "src")})
        self.assertEqual(self.owners(100.3), set())
        self.assertEqual(self.owners(100.5), {(52, "src")})

    def test_reused_descriptor_same_pid_new_socket_is_discontinuous(self):
        self.sample(100., self.owner)
        self.sample(100.2, (V4, PEER, 41, "client", "different-kernel-socket", ""))
        self.assertEqual(self.owners(100.1), set())

    def test_failed_scan_or_long_scan_gap_does_not_bridge_history(self):
        self.sample(100., self.owner)
        self.sample(100.2)
        self.sample(100.4, self.owner)
        self.sample(105., self.owner)
        self.assertEqual(self.owners(100.1), set())
        self.assertEqual(self.owners(100.3), set())
        self.assertEqual(self.owners(103.), set())

    def test_dual_stack_input_and_incomplete_records(self):
        output = "\n".join((
            "p41", "cPython", "f4", "d0x432", "n[::1]:32123->[::1]:8080",
            "f5", "n127.0.0.1:4444->127.0.0.1:8080",
            "f6", "d0x433", "n[fe80::1%lo0]:53->[fe80::2%lo0]:5353"))
        entries = _parse_lsof(output)
        self.assertEqual(entries, {(("::1", 32123), ("::1", 8080), 41, "Python", "0x432", "")})
        self.sample(100., *entries)
        self.sample(100.2, *entries)
        self.assertEqual(self.owners(100.1, ("::1", 32123), ("0:0:0:0:0:0:0:1", 8080)),
                         {(41, "src")})


if __name__ == "__main__":
    unittest.main()
