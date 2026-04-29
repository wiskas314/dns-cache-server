import struct
from typing import Dict, List

DNS_TYPES = {
    1: 'A', 2: 'NS', 5: 'CNAME', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA'
}


def decode_question(data) -> Dict:
    name = []
    i = 0
    while i < len(data):
        length = data[i]
        if not length:
            break
        name.append(
            data[i + 1:i + 1 + length].decode('utf-8', errors='ignore'))
        i += length + 1

    if i + 5 <= len(data):
        q_type, q_class = struct.unpack('!HH', data[i + 1:i + 5])
        return {'name': '.'.join(name), 'type': q_type, 'class': q_class}
    return {'name': '.'.join(name), 'type': 0, 'class': 0}


def decode_dns_name(data, offset: int = 0) -> str:
    name = []
    visited = set()
    curr = offset

    while curr < len(data):
        if curr in visited:
            break
        visited.add(curr)

        length = struct.unpack('!B', data[curr:curr + 1])[0]
        if length == 0:
            break

        if length & 0xC0 == 0xC0:
            if curr + 1 < len(data):
                pointer = struct.unpack('!H', data[curr:curr + 2])[0] & 0x3FFF
                name.append(decode_dns_name(data, pointer))
            break

        if curr + 1 + length <= len(data):
            name.append(data[curr + 1:curr + 1 + length].decode('utf-8',
                                                                errors='ignore'))
            curr += length + 1
        else:
            break

    return '.'.join(name).rstrip('.')


def encode_name(name: str) -> bytes:
    encoded = b''
    name = name.rstrip('.')

    for label in name.split('.'):
        if label:
            encoded += bytes([len(label)]) + label.encode('utf-8')

    encoded += b'\x00'

    return encoded


def extract_answer_data(response: bytes) -> List[bytes]:
    data = []
    i = 12

    while i < len(response):
        length = response[i]
        if length == 0:
            i += 5
            break
        i += length + 1

    while i < len(response):
        try:
            if i + 12 > len(response):
                break
            length = struct.unpack('!H', response[i + 10:i + 12])[0]
            data.append(response[i:i + 12 + length])
            i += 12 + length
        except:
            break

    return data


def get_ttl_from_response(response: bytes) -> int:
    try:
        ans = extract_answer_data(response)
        if ans:
            return struct.unpack("!L", ans[0][4:8])[0]
    except:
        pass
    return 300


def build_error_response(query_header: bytes) -> bytes:
    transaction_id = query_header[:2]
    flags = b'\x81\x82'
    counts = b'\x00\x01\x00\x00\x00\x00\x00\x00'
    return transaction_id + flags + counts