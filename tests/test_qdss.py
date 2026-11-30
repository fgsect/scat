#!/usr/bin/env python3

import os
import struct
import tempfile
import unittest

from scat.parsers.qualcomm import qdss

# Minimal encoder for the layers QdssDecoder understands, to build test streams.

def encode_message(ch: int, ty: int, payload: bytes) -> bytes:
    hdr = bytes([(ch << 5) | 0x03])
    start = 8 + 4 * ((ty >> 6) & 1) + 2 * ((ty >> 5) & 1) + ((ty >> 4) & 1)
    first = payload[:16 - start]
    out = bytes([(ch << 5) | 0x02, 0x54, 0x01]) + b'\x00' * 2 + b'\x01' * 11  # filler unit
    out += bytes([(ch << 5) | 0x13, ty]) + struct.pack('<H', len(payload)) + b'\x00' * (start - 4) + first.ljust(16 - start, b'\x00')
    rest = payload[len(first):]
    while len(rest) >= 240:
        chunks = [rest[16 * i:16 * (i + 1)] for i in range(15)]
        out += b''.join(hdr + c[1:] for c in chunks)
        out += hdr + bytes(c[0] for c in chunks)
        rest = rest[240:]
    while len(rest) > 0:
        out += hdr + b'\x00' * 3 + rest[:12].ljust(12, b'\x00')
        rest = rest[12:]
    return out

def encode_diag_packet(ch: int, pkt: bytes, split: bool) -> bytes:
    if split:
        # Header record with the 4-byte DIAG_LOG_F prefix, then the body
        return (encode_message(ch, 0x43, b'\x98\x01\x00\x00' + pkt[:4] + b'\x01\x00\x00\x00') +
                encode_message(ch, 0x05, pkt[4:]))
    return encode_message(ch, 0x01, b'\x98\x01\x00\x00\x01\x00\x00\x00' + pkt)

def tpiu_encode(data: bytes, trace_id: int = qdss.DIAG_TRACE_ID, noise_every: int = 0) -> bytes:
    out = bytearray()
    n = 0
    for f in range(0, len(data), 14):
        chunk = data[f:f + 14].ljust(14, b'\x00')
        if noise_every and n % noise_every == 0:
            # A frame belonging to another trace ID
            out += tpiu_frame(0x10, b'\xaa' * 14)
        out += tpiu_frame(trace_id, chunk)
        n += 1
    return bytes(out)

def tpiu_frame(trace_id: int, chunk: bytes) -> bytes:
    # Slot 0: ID change followed by a data byte of the new ID, slots 1..7: data
    frame = bytearray(16)
    aux = 0
    frame[0] = (trace_id << 1) | 1
    frame[1] = chunk[0]
    for i in range(1, 8):
        b = chunk[2 * i - 1]
        frame[2 * i] = b & 0xfe
        aux |= (b & 1) << i
        if i < 7:
            frame[2 * i + 1] = chunk[2 * i]
    frame[15] = aux
    return bytes(frame)

def log_packet(log_id: int, body: bytes) -> bytes:
    length = 12 + len(body)
    return struct.pack('<BBHHHQ', 0x10, 0x00, length, length, log_id, 0) + body

def decode(decoder: qdss.QdssDecoder, data: bytes, chunk_size: int) -> list[bytes]:
    pkts = []
    for i in range(0, len(data), chunk_size):
        pkts += list(decoder.feed(data[i:i + chunk_size]))
    pkts += list(decoder.flush())
    return pkts

class TestQdssDecoder(unittest.TestCase):
    def build_stream(self, pkts: list[bytes]) -> bytes:
        units = b''
        for i, pkt in enumerate(pkts):
            units += encode_diag_packet(i % 8, pkt, split=(i % 3 != 0))
        # Units do not start at offset 0 of the stream
        return tpiu_encode(b'\x00' * 5 + units, noise_every=7)

    def test_decode_short_stream(self):
        pkts = [
            log_packet(0xb0c0, bytes(range(20))),
            log_packet(0xb193, bytes(i & 0xff for i in range(600))), # dense blocks
            log_packet(0x5212, bytes(23)),
            b'\x79' + bytes(range(40)),                              # non-LOG DIAG command
        ]
        decoder = qdss.QdssDecoder()
        result = decode(decoder, self.build_stream(pkts), 1 << 20)
        self.assertEqual(result, pkts)
        self.assertEqual(decoder.stats['pkt'], len(pkts))
        self.assertEqual(decoder.stats['invalid_pkt'], 0)

    def test_decode_chunked_stream(self):
        # Long enough to decide the unit phase before the end of the stream, fed in odd-sized chunks
        pkts = [log_packet(0xb000 + i, bytes((i + j) & 0xff for j in range(17 * i % 700))) for i in range(300)]
        stream = self.build_stream(pkts)
        self.assertGreater(len(stream), 16 * (qdss.PHASE_PROBE_UNITS + 1))

        decoder = qdss.QdssDecoder()
        self.assertEqual(decode(decoder, stream, 1000 * 16 + 7), pkts)
        self.assertEqual(decoder.stats['msg_incomplete'], 0)
        self.assertEqual(decoder.stats['pkt_incomplete'], 0)

    def test_invalid_log_length(self):
        good = log_packet(0xb0c0, bytes(20))
        bad = bytearray(log_packet(0xb0c1, bytes(20)))
        bad[2] += 1
        decoder = qdss.QdssDecoder()
        self.assertEqual(decode(decoder, self.build_stream([good, bytes(bad), good]), 1 << 20), [good, good])
        self.assertEqual(decoder.stats['invalid_pkt'], 1)

    def test_truncated_stream(self):
        # The second packet is split into a header and a body record; cut the stream inside the body
        first = log_packet(0xb0c0, bytes(20))
        stream = self.build_stream([first, log_packet(0xb193, bytes(1200))])
        decoder = qdss.QdssDecoder()
        self.assertEqual(decode(decoder, stream[:len(stream) * 3 // 4 // 16 * 16], 1 << 20), [first])
        self.assertEqual(decoder.stats['msg_incomplete'], 1)
        self.assertEqual(decoder.stats['pkt_incomplete'], 1)

class TestQdssSegments(unittest.TestCase):
    def test_segment_index(self):
        self.assertEqual(qdss.segment_index('/tmp/log-bb-qdss/0x0001B0D1.bin'), 0x1b0d1)
        self.assertEqual(qdss.segment_index('0x0000004a.bin.zst'), 0x4a)
        self.assertIsNone(qdss.segment_index('._0x00000045.bin'))
        self.assertIsNone(qdss.segment_index('header.qmdl2'))
        self.assertIsNone(qdss.segment_index('test.qmdl'))

    def test_expand_dump_paths(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ['0x0000000A.bin', '0x00000009.bin', '._0x00000009.bin', 'info.txt', 'header.qmdl2']:
                open(os.path.join(d, name), 'wb').close()
            self.assertEqual(qdss.expand_dump_paths([d, 'test.qmdl']),
                             [os.path.join(d, '0x00000009.bin'), os.path.join(d, '0x0000000A.bin'), 'test.qmdl'])

if __name__ == '__main__':
    unittest.main()
