"""Read pcap and pcapng incrementally (as a capture tool writes them to a pipe) and write pcapng.

Everything the capture tools emit is normalised to pcapng: one interface description per interface, then
enhanced packet blocks with nanosecond timestamps. macOS PKTAP headers are unwrapped into the real link type
and interface name, so the browser never sees PKTAP.
"""
import struct

PCAP_MAGICS = {
    b'\xd4\xc3\xb2\xa1': ('<', 1000), b'\xa1\xb2\xc3\xd4': ('>', 1000),        # microseconds
    b'\x4d\x3c\xb2\xa1': ('<', 1), b'\xa1\xb2\x3c\x4d': ('>', 1),              # nanoseconds
}
SHB = 0x0A0D0D0A
LINKTYPE_PKTAP = 258
LINKTYPE_ETHERNET = 1


class Packet:
    __slots__ = ('ifname', 'linktype', 'ts_ns', 'data', 'orig_len', 'proc')

    def __init__(self, ifname, linktype, ts_ns, data, orig_len, proc=None):
        self.ifname, self.linktype, self.ts_ns, self.data, self.orig_len, self.proc = ifname, linktype, ts_ns, data, orig_len, proc


def unwrap_pktap(data):
    """macOS PKTAP: a header with the interface name and inner link type, then the frame."""
    if len(data) < 36:
        return None
    hlen, _next, dlt = struct.unpack_from('<III', data, 0)
    if hlen < 36 or hlen > len(data):
        return None
    ifname = data[12:36].split(b'\0', 1)[0].decode('ascii', 'replace') or 'pktap'
    proc = None
    if hlen >= 73:
        proc = data[56:73].split(b'\0', 1)[0].decode('utf-8', 'replace') or None
    return ifname, dlt, data[hlen:], proc


class StreamReader:
    """Feed bytes as they arrive; get complete packets back. Handles pcap (any byte order, µs or ns) and pcapng."""

    def __init__(self, default_ifname='capture'):
        self.buf = bytearray()
        self.fmt = None
        self.default_ifname = default_ifname
        self.ifs = []          # pcapng: [(name, linktype, ts_unit_ns)]
        self.end = '<'
        self.errors = 0

    def feed(self, chunk):
        if chunk:
            self.buf += chunk
        out = []
        if self.fmt is None:
            if len(self.buf) < 24:
                return out
            m = bytes(self.buf[:4])
            if m in PCAP_MAGICS:
                self.fmt = 'pcap'
                self.end, self.unit = PCAP_MAGICS[m]
                self.linktype = struct.unpack_from(self.end + 'I', self.buf, 20)[0] & 0x0FFFFFFF
                del self.buf[:24]
            elif struct.unpack_from('<I', self.buf, 0)[0] == SHB:
                self.fmt = 'pcapng'
            else:
                raise ValueError('not a pcap or pcapng stream')
        if self.fmt == 'pcap':
            self._pcap(out)
        else:
            self._pcapng(out)
        return out

    def _emit(self, out, ifname, lt, ts_ns, data, orig):
        proc = None
        if lt == LINKTYPE_PKTAP:
            u = unwrap_pktap(data)
            if not u:
                self.errors += 1
                return
            before = len(data)
            ifname, lt, data, proc = u
            orig -= before - len(data)
        out.append(Packet(ifname, lt, ts_ns, bytes(data), max(orig, len(data)), proc))

    def _pcap(self, out):
        b, e, p = self.buf, self.end, 0
        while len(b) - p >= 16:
            sec, frac, incl, orig = struct.unpack_from(e + 'IIII', b, p)
            if incl > 0x4000000:
                raise ValueError('corrupt pcap record')
            if len(b) - p - 16 < incl:
                break
            data = b[p + 16:p + 16 + incl]
            self._emit(out, self.default_ifname, self.linktype, sec * 1_000_000_000 + frac * self.unit, data, orig)
            p += 16 + incl
        del b[:p]

    def _pcapng(self, out):
        b, p = self.buf, 0
        while len(b) - p >= 12:
            if struct.unpack_from('<I', b, p)[0] == SHB:
                bom = struct.unpack_from('<I', b, p + 8)[0]
                self.end = '<' if bom == 0x1A2B3C4D else '>'
                self.ifs = []
            e = self.end
            btype, blen = struct.unpack_from(e + 'II', b, p)
            if blen < 12 or blen % 4:
                raise ValueError('corrupt pcapng block')
            if len(b) - p < blen:
                break
            body = b[p + 8:p + blen - 4]
            if btype == 1:                                   # interface description
                lt = struct.unpack_from(e + 'H', body, 0)[0]
                name, desc, unit = None, None, 1000
                o = 8
                while o + 4 <= len(body):
                    code, ln = struct.unpack_from(e + 'HH', body, o)
                    if code == 0:
                        break
                    val = bytes(body[o + 4:o + 4 + ln])
                    if code == 2:
                        name = val.split(b'\0', 1)[0].decode('utf-8', 'replace')
                    elif code == 3:
                        desc = val.split(b'\0', 1)[0].decode('utf-8', 'replace')
                    elif code == 9 and ln >= 1:
                        r = val[0]
                        unit = (1e9 / (2 ** (r & 0x7F))) if r & 0x80 else 10 ** (9 - r)
                    o += 4 + ((ln + 3) & ~3)
                self.ifs.append((desc or name or 'if%d' % len(self.ifs), lt, unit))
            elif btype == 6:                                 # enhanced packet
                ifid, hi, lo, cap, orig = struct.unpack_from(e + 'IIIII', body, 0)
                name, lt, unit = self.ifs[ifid] if ifid < len(self.ifs) else ('if%d' % ifid, LINKTYPE_ETHERNET, 1000)
                self._emit(out, name, lt, int(((hi << 32) | lo) * unit), body[20:20 + cap], orig)
            elif btype == 3 and self.ifs:                    # simple packet
                orig = struct.unpack_from(e + 'I', body, 0)[0]
                name, lt, unit = self.ifs[0]
                self._emit(out, name, lt, 0, body[4:4 + min(orig, len(body) - 4)], orig)
            p += blen
        del b[:p]


def _opt(code, val):
    return struct.pack('<HH', code, len(val)) + val + b'\0' * (-len(val) % 4)


def shb(app='Capsight'):
    opts = _opt(4, app.encode()) + b'\0\0\0\0'
    body = struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1) + opts
    n = 12 + len(body)
    return struct.pack('<II', SHB, n) + body + struct.pack('<I', n)


def idb(linktype, name, snaplen=262144):
    opts = _opt(2, name.encode('utf-8')) + _opt(9, b'\x09') + b'\0\0\0\0'     # if_name, if_tsresol = 10^-9
    body = struct.pack('<HHI', linktype, 0, snaplen) + opts
    n = 12 + len(body)
    return struct.pack('<II', 1, n) + body + struct.pack('<I', n)


def epb(ifid, ts_ns, data, orig_len):
    pad = b'\0' * (-len(data) % 4)
    n = 32 + len(data) + len(pad)
    return struct.pack('<IIIIIII', 6, n, ifid, (ts_ns >> 32) & 0xFFFFFFFF, ts_ns & 0xFFFFFFFF, len(data), orig_len) + data + pad + struct.pack('<I', n)
