"""Periksa bagian pesan DNS yang sudah tersimpan, tanpa akses jaringan."""

import argparse
from collections import Counter
import json
from pathlib import Path
import struct

import dns.name
import dns.rdatatype


FIXTURE = Path(__file__).resolve().parent / 'data' / 'pesan_sintetis.hex'


def wire_composition(raw):
    """Measure occupied on-wire bytes, including compressed owner names and OPT.

    Every RR occupies exactly owner_bytes + 10 + RDLENGTH bytes. A compression
    pointer counts only its own bytes, not the bytes at its destination.
    """
    if len(raw) < 12:
        raise ValueError('Short DNS header')
    counts = struct.unpack_from('!4H', raw, 4)
    offset = 12
    sizes = {'header_bytes': 12}
    records = []
    types = Counter()
    for label, count in zip(('question', 'answer', 'authority', 'additional'), counts):
        start = offset
        for index in range(count):
            rr_start = offset
            _, consumed = dns.name.from_wire(raw, offset)
            offset += consumed
            if label == 'question':
                if offset + 4 > len(raw):
                    raise ValueError('Incomplete question')
                offset += 4
                continue
            if offset + 10 > len(raw):
                raise ValueError('Incomplete RR header')
            typ, cls, ttl, rdlen = struct.unpack_from('!HHIH', raw, offset)
            offset += 10
            rdata_start = offset
            offset += rdlen
            if offset > len(raw):
                raise ValueError('Incomplete RDATA')
            name = dns.rdatatype.to_text(typ)
            rr_bytes = offset - rr_start
            records.append(dict(section=label, rr_index=index + 1, rrtype=name, rrtype_code=typ, rrclass=cls, ttl=ttl,
                                offset_start=rr_start, offset_end=offset,
                                owner_wire_bytes=consumed, rr_header_bytes=10,
                                rdata_offset=rdata_start, rdata_bytes=rdlen, rr_wire_bytes=rr_bytes))
            types[name] += rr_bytes
        sizes[label + '_bytes'] = offset - start
        sizes[label + '_wire_count'] = count
    sizes['message_size_verified'] = (offset == len(raw) and
        sum(sizes[k + '_bytes'] for k in ('header','question','answer','authority','additional')) == len(raw) and
        sum(r['rr_wire_bytes'] for r in records) == sum(sizes[k + '_bytes'] for k in ('answer','authority','additional')))
    sizes['rr_records'] = records
    for kind in ('RRSIG', 'DNSKEY', 'NSEC', 'NSEC3', 'OPT'):
        sizes[kind.lower() + '_wire_bytes'] = types[kind]
        sizes[kind.lower() + '_rdata_bytes'] = sum(r['rdata_bytes'] for r in records if r['rrtype'] == kind)
    return sizes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('hex', type=Path, nargs='?', default=FIXTURE,
                        help='Teks heksadesimal pesan DNS tanpa header transport.')
    args = parser.parse_args()
    raw = bytes.fromhex(args.hex.read_text(encoding='ascii'))
    laporan = wire_composition(raw)
    if not laporan['message_size_verified']:
        raise ValueError('Jumlah ukuran bagian tidak cocok dengan panjang pesan.')
    laporan.pop('rr_records')
    print(json.dumps(laporan, indent=2))


if __name__ == '__main__':
    main()
