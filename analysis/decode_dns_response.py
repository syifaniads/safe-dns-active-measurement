"""Decode archived DNS messages without creating queries or opening sockets."""

import base64
import hashlib
import json
import struct
from collections import Counter

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype


def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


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
            owner, consumed = dns.name.from_wire(raw, offset)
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
            records.append(dict(section=label, rr_index=index + 1, owner=owner.to_text(),
                                rrtype=name, rrtype_code=typ, rrclass=cls, ttl=ttl,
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


def dnskey_bits(record):
    key = bytes(record.key)
    alg = int(record.algorithm)
    if alg in (1, 5, 7, 8, 10) and key:
        # RFC 3110 exponent-length encoding, then unsigned modulus.
        if key[0]:
            start, n = 1, key[0]
        elif len(key) >= 3:
            start, n = 3, int.from_bytes(key[1:3], 'big')
        else:
            return None
        if n and start + n < len(key):
            return int.from_bytes(key[start+n:], 'big').bit_length()
    expected = {13: (64, 256), 14: (96, 384), 15: (32, 255), 16: (57, 448)}
    if alg in expected and len(key) == expected[alg][0]:
        return expected[alg][1]
    return None


def crypto_metadata(response):
    algorithms = {kind: Counter() for kind in ('DNSKEY', 'RRSIG')}
    keys = []
    nxname_count = 0
    ordinary_nsec = nsec3 = 0
    for section in (response.answer, response.authority, response.additional):
        for rrset in section:
            kind = dns.rdatatype.to_text(rrset.rdtype)
            for record in rrset:
                if kind in algorithms:
                    algorithms[kind][int(record.algorithm)] += 1
                if kind == 'DNSKEY':
                    keys.append(dict(algorithm=int(record.algorithm), public_key_bytes=len(record.key),
                                     key_bits=dnskey_bits(record)))
                if kind == 'NSEC':
                    if any(window == 0 and len(bitmap) > 16 and bitmap[16] & 128
                           for window, bitmap in record.windows):
                        nxname_count += 1
                    else:
                        ordinary_nsec += 1
                elif kind == 'NSEC3':
                    nsec3 += 1
    kinds = [k for k, n in [('Compact Denial', nxname_count), ('NSEC', ordinary_nsec), ('NSEC3', nsec3)] if n]
    families = set()
    for alg in set(algorithms['DNSKEY']) | set(algorithms['RRSIG']):
        families.add('RSA' if alg in (1, 5, 7, 8, 10) else 'ECDSA' if alg in (13, 14) else 'Other')
    return dict(dnskey_algorithms=json.dumps(algorithms['DNSKEY'], sort_keys=True),
                rrsig_algorithms=json.dumps(algorithms['RRSIG'], sort_keys=True),
                dnskey_material=json.dumps(keys, sort_keys=True),
                crypto_algorithm_family='Mixed' if len(families)>1 else next(iter(families), 'Unknown'),
                nxname_count=nxname_count, compact_denial_indicator=bool(nxname_count),
                denial_mechanism='Mixed' if len(kinds)>1 else (kinds[0] if kinds else 'Unclassified'))


def parse_response(e, q, wire, raw, row):
    # Raw evidence is preserved even when parsing/reconciliation fails.
    row.update(response_bytes=len(raw), raw_response_base64=base64.b64encode(raw).decode('ascii'),
               raw_resp_sha256=hash_bytes(raw))
    try:
        comp = wire_composition(raw)
        row.update(comp)
    except Exception as exc:
        row.update(message_size_verified=False, error='WIRE_RECONCILIATION_FAILED',
                   error_detail=type(exc).__name__)
        return row
    if not comp['message_size_verified']:
        row['error'] = 'WIRE_RECONCILIATION_FAILED'
        return row
    try:
        # Preserve individual records rather than merging/de-duplicating RRsets.
        r = dns.message.from_wire(raw, ignore_trailing=False, one_rr_per_rrset=True)
        row.update(crypto_metadata(r))
    except Exception as exc:
        row.update(error='PARSE_OR_METADATA_ERROR', error_detail=type(exc).__name__)
        return row
    identity = bool(r.flags & dns.flags.QR) and q.is_response(r) and r.question == q.question
    aa = bool(r.flags & dns.flags.AA)
    tc = bool(r.flags & dns.flags.TC)
    code = r.rcode()
    alias = any(rr.rdtype in (dns.rdatatype.CNAME, dns.rdatatype.DNAME) for rr in r.answer)
    positive = any(rr.rdtype == q.question[0].rdtype for rr in r.answer) or (q.question[0].rdtype == dns.rdatatype.ANY and bool(r.answer))
    negative_evidence = any(rr.rdtype in (dns.rdatatype.SOA, dns.rdatatype.NSEC, dns.rdatatype.NSEC3) for rr in r.authority)
    valid = identity and aa
    eligible = valid and code in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN)
    if not eligible:
        response_type = 'INVALID_OR_NON_ELIGIBLE'
    elif code == dns.rcode.NXDOMAIN:
        response_type = 'NXDOMAIN'
    elif alias:
        response_type = 'CNAME'
    elif positive:
        response_type = 'POSITIVE'
    elif tc:
        response_type = 'INDETERMINATE_TRUNCATED'
    elif negative_evidence:
        response_type = 'NODATA'
    else:
        response_type = 'UNCONFIRMED_NODATA'
        eligible = False
    natural = e['measurement_group'] == 'main' and response_type == 'NXDOMAIN'
    counts = Counter(rr['rrtype'] for rr in comp['rr_records'])
    row.update(identity_valid=identity, valid_transaction=valid, response_valid=eligible,
               aa=aa, tc=tc, rcode=dns.rcode.to_text(code), response_type=response_type,
               ra=bool(r.flags & dns.flags.RA), ad=bool(r.flags & dns.flags.AD),
               cname_present=alias, natural_apex_nxdomain=natural,
               nodata_evidence=negative_evidence,
               included_in_analysis=eligible and row['transport_protocol']=='UDP' and not natural,
               response_complete=eligible and not tc,
               answer_rr_count=comp['answer_wire_count'], authority_rr_count=comp['authority_wire_count'],
               additional_rr_count=comp['additional_wire_count'],
               **{k.lower()+'_count': counts[k] for k in ('RRSIG','DNSKEY','NSEC','NSEC3','OPT')},
               amplification_factor=(len(raw)/len(wire)) if eligible and row['transport_protocol']=='UDP' else None)
    if not identity: row['error'] = 'INVALID_TRANSACTION'
    elif not aa: row['error'] = 'NON_AUTHORITATIVE'
    elif code not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN): row['error'] = 'RCODE_' + dns.rcode.to_text(code)
    elif not eligible: row['error'] = 'UNCONFIRMED_NODATA'
    if response_type not in ('NODATA', 'NXDOMAIN') and not row['compact_denial_indicator'] and row['denial_mechanism']=='Unclassified':
        row['denial_mechanism'] = 'Not applicable' if response_type in ('POSITIVE','CNAME') and not tc else 'Unclassified'
    return row
