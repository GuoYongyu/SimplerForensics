#!/usr/bin/env python3
"""Build local binary range shards from bundled upstream data. No network needed."""
import csv
import gzip
import hashlib
import ipaddress
import json
import struct
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'ip-lookup/data'
OUT = DATA / 'indexed'


def xdb_rows(version):
    data = (DATA / f'ip2region/ip2region_v{version}.xdb').read_bytes()
    first, last = struct.unpack_from('<II', data, 8)
    width = 4 if version == 4 else 16
    stride = 2 * width + 6
    for offset in range(first, last + 1, stride):
        lo = int.from_bytes(data[offset:offset + width], 'little' if version == 4 else 'big')
        hi = int.from_bytes(data[offset + width:offset + 2 * width], 'little' if version == 4 else 'big')
        length, pointer = struct.unpack_from('<HI', data, offset + 2 * width)
        values = data[pointer:pointer + length].decode().split('|')
        fields = dict(zip(('country', 'region', 'city', 'isp', 'countryCode'), values))
        yield version, lo, hi, {k: v for k, v in fields.items() if v and v != '0'}


def text_rows(source):
    path = DATA / ('dbip-country-lite-2026-11.csv.gz' if source == 'dbip' else 'ip2asn-combined.tsv.gz')
    with gzip.open(path, 'rt', newline='') as stream:
        for row in csv.reader(stream, delimiter=',' if source == 'dbip' else '\t'):
            if not row:
                continue
            low, high = ipaddress.ip_address(row[0]), ipaddress.ip_address(row[1])
            if source == 'dbip':
                fields = {'countryCode': row[2]} if row[2] != 'ZZ' else {}
            else:
                fields = {}
                if row[2] != '0':
                    fields['asn'] = 'AS' + row[2]
                    fields['isp'] = row[4]
                if row[3] not in ('None', 'ZZ'):
                    fields['countryCode'] = row[3]
            # Unassigned / unrouted records have no usable location or ASN.
            if fields:
                yield low.version, int(low), int(high), fields


def build(source, rows):
    buckets = defaultdict(list)
    for version, low, high, fields in rows:
        width = 4 if version == 4 else 16
        prefix_bits = 8
        shift = width * 8 - prefix_bits
        for prefix in range(low >> shift, (high >> shift) + 1):
            buckets[(version, prefix_bits, prefix)].append((low, high, fields))
    sizes = {}
    pending = list(buckets.items())
    while pending:
        (version, bits, prefix), records = pending.pop()
        width = 4 if version == 4 else 16
        if len(records) > 8192 and bits < 32:
            children = defaultdict(list)
            new_bits = bits + 4
            shift = width * 8 - new_bits
            for low, high, fields in records:
                first = max(low >> shift, prefix << 4)
                last = min(high >> shift, (prefix << 4) + 15)
                for child in range(first, last + 1):
                    children[(version, new_bits, child)].append((low, high, fields))
            pending.extend(children.items())
            continue
        width = 4 if version == 4 else 16
        records.sort(key=lambda r: r[0])
        table, ids, binary = [], {}, bytearray()
        previous = -1
        for low, high, fields in records:
            if low <= previous:
                raise ValueError(f'Overlapping ranges: {source}/{version}/{prefix}')
            previous = high
            key = json.dumps(fields, ensure_ascii=False, sort_keys=True)
            if key not in ids:
                ids[key] = len(table)
                table.append(fields)
            binary.extend(low.to_bytes(width, 'big'))
            binary.extend(high.to_bytes(width, 'big'))
            binary.extend(struct.pack('<I', ids[key]))
        # Header: magic, IP byte width, record count. Fixed records then JSON dictionary.
        payload = b'IPR1' + struct.pack('<II', width, len(records)) + binary + json.dumps(table, ensure_ascii=False, separators=(',', ':')).encode()
        name = f'{source}/{hashlib.sha256(payload).hexdigest()[:24]}.bin'
        target = OUT / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        sizes[f'{version}/{bits}/{prefix:x}'] = {'file': name, 'size': len(payload)}
    return sizes


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.rglob('*.bin'):
        old.unlink()
    manifest = {'format': 1, 'sources': {}}
    for source in ('ip2region', 'dbip', 'iptoasn'):
        rows = (row for version in (4, 6) for row in xdb_rows(version)) if source == 'ip2region' else text_rows(source)
        sizes = build(source, rows)
        manifest['sources'][source] = sizes
        print(source, len(sizes), 'shards,', sum(item['size'] for item in {v['file']: v for v in sizes.values()}.values()), 'bytes')
    manifest['inputs'] = {str(path.relative_to(DATA)): hashlib.sha256(path.read_bytes()).hexdigest() for path in (DATA / 'ip2region').glob('*.xdb')}
    for path in DATA.glob('*.gz'):
        manifest['inputs'][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    (OUT / 'manifest.json').write_text(json.dumps(manifest, separators=(',', ':')))


if __name__ == '__main__':
    main()
