"""Check wire section sizes in a stored DNS message."""

import argparse
import json
from pathlib import Path

from decode_dns_response import wire_composition


FIXTURE = Path(__file__).resolve().parent / 'data' / 'synthetic_wire_message.hex'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('hex', type=Path, nargs='?', default=FIXTURE,
                        help='Hexadecimal DNS message without transport headers.')
    args = parser.parse_args()
    raw = bytes.fromhex(args.hex.read_text(encoding='ascii'))
    report = wire_composition(raw)
    if not report['message_size_verified']:
        raise ValueError('The total section size does not match the message length.')
    report.pop('rr_records')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
