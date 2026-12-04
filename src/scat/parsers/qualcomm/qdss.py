#!/usr/bin/env python3
# coding: utf8
# SPDX-License-Identifier: GPL-2.0-or-later

# Experimental decoder for Qualcomm DIAG data stored as QDSS (CoreSight) trace,
# as found in iOS baseband log dumps (log-bb-*-qdss/0x????????.bin).
#
# The format was reverse engineered from dumps, no vendor documentation was used.
# Layers, from outside to inside:
#
# 1. CoreSight TPIU formatter frames (16 bytes). Trace ID 0x32 carries DIAG data.
#    The current trace ID carries over between consecutive segment files.
# 2. 16-byte units. u[0] = channel << 5 | kind, with up to 8 interleaved channels.
#    kind 0x13: start of a message. u[1] = type, u[2:4] = message length (LE),
#               payload starts at 8 + 4*(type>>6 & 1) + 2*(type>>5 & 1) + (type>>4 & 1).
#    kind 0x03: continuation. Normally carries u[4:16]. While at least 240 bytes
#               are missing, 16 units form a dense block: units 0..14 carry 16
#               bytes each with byte 0 displaced into unit 15 (spill[1:16]).
#    kind 0x02/0x00: filler, ignored.
# 3. Messages chained per channel into DIAG packets, by type & 7:
#    3: header '98 01 00 00' + prefix + 4 bytes, starts a packet with that prefix
#    4: body fragment, 5: last body fragment
#    1: self-contained record ('98 01 00 00' + 4 bytes + packet), or ends the pending packet
#    2: non-DIAG trace record, ignored
#
# The resulting DIAG packets have neither HDLC framing nor CRC.

import collections
import os
import re
import struct
from typing import Iterator

QDSS_SEGMENT_RE = re.compile(r'^0x([0-9A-Fa-f]{8})\.bin(\.(gz|bz2|xz|zst))?$')

DIAG_TRACE_ID = 0x32
FRAME_LEN = 16
UNIT_LEN = 16
DENSE_BLOCK_UNITS = 16
DENSE_BLOCK_MIN = 240
PHASE_PROBE_UNITS = 4000

def segment_index(fname: str) -> int | None:
    """Return the segment number of a QDSS segment file name, or None if it is not one."""
    m = QDSS_SEGMENT_RE.match(os.path.basename(fname))
    if m is None:
        return None
    return int(m.group(1), 16)

def expand_dump_paths(paths: list[str]) -> list[str]:
    """Replace directories with the QDSS segment files they contain, in segment order."""
    expanded = []
    for p in paths:
        if os.path.isdir(p):
            segments = [f for f in os.listdir(p) if segment_index(f) is not None]
            segments.sort(key=lambda f: segment_index(f)) # type: ignore
            expanded += [os.path.join(p, f) for f in segments]
        else:
            expanded.append(p)
    return expanded

class QdssDecoder:
    def __init__(self, trace_id: int = DIAG_TRACE_ID):
        self.trace_id = trace_id
        self.stats = collections.Counter()
        self.reset()

    def reset(self) -> None:
        """Forget all state and start a new, independent stream."""
        self.frame_buf = b''
        self.cur_id = None
        self.stream = bytearray()
        self.phase = None
        self.msgs = {}
        self.pkts = {}

    def feed(self, data: bytes) -> Iterator[bytes]:
        """Decode the next chunk of the stream and yield complete DIAG packets."""
        data = self.frame_buf + data
        end = len(data) - (len(data) % FRAME_LEN)
        self.frame_buf = data[end:]
        self.stream += self._deframe(data[:end])

        if self.phase is None:
            if len(self.stream) < UNIT_LEN * (PHASE_PROBE_UNITS + 1):
                return
            self._set_phase()
        yield from self._process_units()

    def flush(self) -> Iterator[bytes]:
        """Decode what is left at the end of the stream and count unfinished packets."""
        if self.phase is None and len(self.stream) >= UNIT_LEN:
            self._set_phase()
        if self.phase is not None:
            yield from self._process_units()
        self.stats['msg_incomplete'] += len(self.msgs)
        self.stats['pkt_incomplete'] += len(self.pkts)
        self.reset()

    def _deframe(self, data: bytes) -> bytearray:
        out = bytearray()
        want = self.trace_id
        cur = self.cur_id
        for f in range(0, len(data), FRAME_LEN):
            aux = data[f + 15]
            for i in range(8):
                b = data[f + 2 * i]
                if b & 1:
                    # Trace ID change. The following byte belongs to the old ID if the aux bit is set.
                    new_id = b >> 1
                    if i < 7:
                        if (aux >> i) & 1:
                            if cur == want:
                                out.append(data[f + 2 * i + 1])
                            cur = new_id
                        else:
                            cur = new_id
                            if cur == want:
                                out.append(data[f + 2 * i + 1])
                    else:
                        cur = new_id
                else:
                    if cur == want:
                        out.append(b | ((aux >> i) & 1))
                        if i < 7:
                            out.append(data[f + 2 * i + 1])
        self.cur_id = cur
        return out

    def _set_phase(self) -> None:
        # Units are not necessarily aligned to the start of the stream: pick the offset
        # at which most units have a known kind.
        best_phase, best_count = 0, -1
        for phase in range(UNIT_LEN):
            limit = min(len(self.stream), phase + UNIT_LEN * PHASE_PROBE_UNITS)
            count = sum(1 for i in range(phase, limit - UNIT_LEN + 1, UNIT_LEN)
                        if self.stream[i] & 0x1f in (0x00, 0x02, 0x03, 0x13))
            if count > best_count:
                best_phase, best_count = phase, count
        self.phase = best_phase
        del self.stream[:best_phase]

    def _process_units(self) -> Iterator[bytes]:
        end = len(self.stream) - (len(self.stream) % UNIT_LEN)
        buf = bytes(self.stream[:end])
        del self.stream[:end]
        for off in range(0, end, UNIT_LEN):
            msg = self._process_unit(buf[off:off + UNIT_LEN])
            if msg is not None:
                yield from self._process_message(*msg)

    def _process_unit(self, u: bytes) -> tuple[int, int, bytes] | None:
        ch = u[0] >> 5
        kind = u[0] & 0x1f

        if kind == 0x13:
            if ch in self.msgs:
                self.stats['msg_incomplete'] += 1
            ty = u[1]
            length = struct.unpack('<H', u[2:4])[0]
            start = 8 + 4 * ((ty >> 6) & 1) + 2 * ((ty >> 5) & 1) + ((ty >> 4) & 1)
            self.msgs[ch] = s = {'type': ty, 'len': length, 'data': bytearray(u[start:]), 'block': []}
        elif kind == 0x03:
            s = self.msgs.get(ch)
            if s is None:
                self.stats['orphan_unit'] += 1
                return None
            if s['block'] or s['len'] - len(s['data']) >= DENSE_BLOCK_MIN:
                s['block'].append(u)
                if len(s['block']) == DENSE_BLOCK_UNITS:
                    spill = s['block'][-1]
                    for i in range(DENSE_BLOCK_UNITS - 1):
                        s['data'] += bytes([spill[i + 1]]) + s['block'][i][1:]
                    s['block'] = []
            else:
                s['data'] += u[4:]
        else:
            return None

        if not s['block'] and len(s['data']) >= s['len']:
            del self.msgs[ch]
            return ch, s['type'], bytes(s['data'][:s['len']])
        return None

    def _process_message(self, ch: int, ty: int, m: bytes) -> Iterator[bytes]:
        t = ty & 7
        if t == 3:
            if ch in self.pkts:
                self.stats['pkt_incomplete'] += 1
            self.pkts[ch] = [m[4:-4] if len(m) >= 8 else b'', bytearray()]
        elif t in (4, 5):
            p = self.pkts.get(ch)
            if p is None:
                self.stats['body_without_header'] += 1
                return
            p[1] += m
            if t == 5 or ty & 1:
                del self.pkts[ch]
                yield from self._emit(p[0] + bytes(p[1]))
        elif t == 1:
            if m[:4] == b'\x98\x01\x00\x00' and len(m) >= 8:
                yield from self._emit(m[8:])
            else:
                p = self.pkts.pop(ch, None)
                yield from self._emit((p[0] + bytes(p[1]) if p else b'') + m)

    def _emit(self, pkt: bytes) -> Iterator[bytes]:
        if len(pkt) < 1 or (pkt[0] == 0x10 and not self._valid_log(pkt)):
            self.stats['invalid_pkt'] += 1
            return
        self.stats['pkt'] += 1
        yield pkt

    @staticmethod
    def _valid_log(pkt: bytes) -> bool:
        if len(pkt) < 16:
            return False
        len1, len2 = struct.unpack('<HH', pkt[2:6])
        return len1 == len2 == len(pkt) - 4
