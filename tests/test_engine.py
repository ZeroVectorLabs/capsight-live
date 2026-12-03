import os, queue, sys, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))
from capsight_live import capture, pcapio

ETH = bytes.fromhex('ffffffffffff0011223344550800') + bytes(46)


class Engine(unittest.TestCase):
    def test_window_stream_and_trim(self):
        e = capture.Engine(ring_seconds=60, ring_bytes=10_000)
        q = e.subscribe()
        now = time.time_ns()
        for i in range(400):
            e._add(pcapio.Packet('eth0' if i % 2 else 'wlan0', 1, now - (400 - i) * 1_000_000, ETH, 60))
        st = e.status()
        self.assertEqual(st['packets'], 400)
        self.assertEqual({i['name'] for i in st['interfaces']}, {'eth0', 'wlan0'})
        self.assertLessEqual(st['window']['bytes'], 10_000)            # trimmed to the byte budget
        data, n = e.window(60)
        pk = pcapio.StreamReader().feed(data)
        self.assertEqual(len(pk), n)
        self.assertTrue(0 < n < 400)
        self.assertEqual({p.ifname for p in pk}, {'eth0', 'wlan0'})
        # the subscriber got the header, both interface blocks and every packet
        got = b''
        while True:
            try:
                got += q.get_nowait()
            except queue.Empty:
                break
        self.assertEqual(len(pcapio.StreamReader().feed(got)), 400)

    def test_old_packets_leave_the_window(self):
        e = capture.Engine(ring_seconds=5)
        now = time.time_ns()
        e._add(pcapio.Packet('eth0', 1, now - 30_000_000_000, ETH, 60))
        e._add(pcapio.Packet('eth0', 1, now, ETH, 60))
        self.assertEqual(e.window(5)[1], 1)

    def test_filter_excludes_own_ports(self):
        f = capture.build_filter([52310, 52311], 'not port 22')
        self.assertEqual(f, 'not (tcp port 52310 or tcp port 52311) and (not port 22)')

    def test_command_lines(self):
        s = capture.ToolSource('/usr/sbin/tcpdump', 'not (tcp port 1)')
        cmd = s.command()
        self.assertIn('-w', cmd)
        self.assertEqual(cmd[cmd.index('-w') + 1], '-')
        if capture.OS == 'windows':
            s = capture.ToolSource('dumpcap.exe', 'x', ifaces=[('1', 'Ethernet'), ('2', 'Wi-Fi')])
            self.assertEqual(s.command().count('-i'), 2)
        else:
            self.assertIn('pktap,all' if capture.OS == 'macos' else 'any', cmd)


if __name__ == '__main__':
    unittest.main()
