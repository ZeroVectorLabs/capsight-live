import os, struct, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))
from capsight_live import pcapio

ETH = bytes.fromhex('ffffffffffff0011223344550800') + bytes(46)


def pcap(packets, lt=1, endian='<', nano=False):
    magic = 0xa1b23c4d if nano else 0xa1b2c3d4
    out = struct.pack(endian + 'IHHiIII', magic, 2, 4, 0, 0, 65535, lt)
    for ts, data in packets:
        sec, frac = int(ts), int(round((ts % 1) * (1e9 if nano else 1e6)))
        out += struct.pack(endian + 'IIII', sec, frac, len(data), len(data)) + data
    return out


class Reader(unittest.TestCase):
    def feed_all(self, data, step):
        r, out = pcapio.StreamReader('x'), []
        for i in range(0, len(data), step):
            out += r.feed(data[i:i + step])
        return out

    def test_pcap_variants_and_chunking(self):
        for endian in '<>':
            for nano in (False, True):
                data = pcap([(1700000000.25, ETH), (1700000001.5, ETH + b'xy')], endian=endian, nano=nano)
                for step in (1, 7, 64, len(data)):
                    pk = self.feed_all(data, step)
                    self.assertEqual(len(pk), 2)
                    self.assertEqual(pk[0].ts_ns, 1700000000_250000000)
                    self.assertEqual(pk[1].data, ETH + b'xy')

    def test_pcapng_roundtrip(self):
        blob = pcapio.shb() + pcapio.idb(1, 'eth0') + pcapio.idb(0, 'lo0')
        blob += pcapio.epb(0, 1_700_000_000_123_456_789, ETH, 60) + pcapio.epb(1, 1_700_000_001_000_000_000, b'\x02\0\0\0' + bytes(20), 24)
        for step in (1, 5, 33, len(blob)):
            pk = self.feed_all(blob, step)
            self.assertEqual([(p.ifname, p.linktype) for p in pk], [('eth0', 1), ('lo0', 0)])
            self.assertEqual(pk[0].ts_ns, 1_700_000_000_123_456_789)
            self.assertEqual(pk[0].data, ETH)

    def test_pktap_unwrapped(self):
        hdr = struct.pack('<III', 108, 1, 1) + b'en0'.ljust(24, b'\0') + bytes(20) + b'Safari'.ljust(17, b'\0')
        hdr = hdr.ljust(108, b'\0')
        pk = self.feed_all(pcap([(5.0, hdr + ETH)], lt=258), 10)
        self.assertEqual((pk[0].ifname, pk[0].linktype, pk[0].proc, pk[0].data, pk[0].orig_len), ('en0', 1, 'Safari', ETH, len(ETH)))

    def test_rejects_garbage(self):
        with self.assertRaises(ValueError):
            pcapio.StreamReader().feed(b'hello world, not a capture file')


if __name__ == '__main__':
    unittest.main()
