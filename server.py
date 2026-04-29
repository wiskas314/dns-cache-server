import socket
import struct
import time
import sys
import traceback
from typing import Dict, Tuple, Optional, List

from cache import DNSCache
from dns_utils import (DNS_TYPES, decode_question, decode_dns_name,
                       encode_name,
                       extract_answer_data, get_ttl_from_response,
                       build_error_response)


class DNSServer:
    FALLBACK_DNS = ('8.8.8.8', 53)

    def __init__(self, port: int = 53, forwarder: str = '8.8.8.8:53',
                 cache_file: Optional[str] = None, max_depth: int = 10):
        self.port = port
        self.forwarder_host, self.forwarder_port = self._parse_forwarder(
            forwarder)
        self.cache = DNSCache(cache_file)
        self.max_depth = max_depth
        self.request_chain = set()
        self.server_ips = self._get_server_ips()
        self.is_self_reference = self._check_self_reference()

    def _parse_forwarder(self, forwarder: str) -> Tuple[str, int]:
        if ':' in forwarder:
            host, port = forwarder.rsplit(':', 1)
            return host, int(port)
        return forwarder, 53

    def _get_server_ips(self) -> List[str]:
        ips = ['127.0.0.1', 'localhost', '::1']

        try:
            hostname = socket.gethostname()
            ips.append(hostname)

            host_ips = socket.gethostbyname_ex(hostname)[2]
            ips.extend(host_ips)


            ips.extend(['0.0.0.0', '::'])

        except Exception as e:
            print(f"Warning: Could not get server IPs: {e}", file=sys.stderr)

        return list(set(ips))  # Убираем дубликаты

    def _check_self_reference(self) -> bool:
        if self.forwarder_host in self.server_ips:
            if self.forwarder_port == self.port:
                print("=" * 60, file=sys.stderr)
                print("WARNING: Self-reference detected!", file=sys.stderr)
                print(
                    f"  Forwarder: {self.forwarder_host}:{self.forwarder_port}",
                    file=sys.stderr)
                print(f"  Server:    {self.server_ips[0]}:{self.port}",
                      file=sys.stderr)
                print(
                    f"  Action:    Using fallback DNS {self.FALLBACK_DNS[0]}:{self.FALLBACK_DNS[1]}",
                    file=sys.stderr)
                print("=" * 60, file=sys.stderr)
                return True

        return False

    def run(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            sock.bind(('', self.port))
            print(f"DNS Server started successfully on port {self.port}")
            print(
                f"Server IPs: {', '.join(self.server_ips[:3])}{'...' if len(self.server_ips) > 3 else ''}")

            if self.is_self_reference:
                print(
                    f"Forwarder: FALLBACK -> {self.FALLBACK_DNS[0]}:{self.FALLBACK_DNS[1]} (self-reference detected)")
            else:
                print(
                    f"Forwarder: {self.forwarder_host}:{self.forwarder_port}")

            print(f"CNAME aliasing enabled")
            sys.stdout.flush()

            while True:
                try:
                    data, addr = sock.recvfrom(512)
                    response = self.handle_request(data, addr)
                    if response:
                        sock.sendto(response, addr)
                except Exception as e:
                    print(f"Error handling request: {e}", file=sys.stderr)

        except PermissionError:
            print(f"Error: Permission denied to bind to port {self.port}. "
                  f"Try running with sudo or use a port > 1024",
                  file=sys.stderr)
            sys.exit(1)
        except OSError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        finally:
            sock.close()

    def handle_request(self, data, addr: Tuple[str, int]) -> Optional[bytes]:

        try:
            question = decode_question(data[12:])
            query_type = question['type']
            query_name = question['name']
            query_class = question['class']
            type_str = DNS_TYPES.get(query_type, str(query_type))
            client_ip = addr[0]

            key = (query_name, query_type, query_class)

            if query_type == 1:
                canonical = self.cache.get_canonical(query_name)
                if canonical != query_name.lower():
                    canonical_key = (canonical, query_type, query_class)
                    cached_entry = self.cache.get(canonical_key)

                    if cached_entry:
                        print(
                            f"{client_ip}, A, {query_name}, cache (via CNAME: {canonical})")
                        sys.stdout.flush()
                        return self.build_response_with_cname(
                            data[:12], query_name, canonical, cached_entry,
                            query_type, query_class
                        )

            cached_entry = self.cache.get(key)
            if cached_entry:
                print(f"{client_ip}, {type_str}, {query_name}, cache")
                sys.stdout.flush()
                return self.build_response_from_cache(data[:12], cached_entry,
                                                      key)

            print(f"{client_ip}, {type_str}, {query_name}, forwarder")
            sys.stdout.flush()

            request_id = f"{query_name}:{query_type}"
            if request_id in self.request_chain:
                print(f"Warning: Circular reference detected for {query_name}",
                      file=sys.stderr)
                return build_error_response(data[:12])

            if len(self.request_chain) >= self.max_depth:
                print(f"Warning: Max recursion depth reached", file=sys.stderr)
                return build_error_response(data[:12])

            self.request_chain.add(request_id)
            try:
                response = self.forward_request(data)
                if response:
                    self.cache_response_with_cname(response, key)
                    self.cache.save_cache()
                    return response
                return build_error_response(data[:12])
            finally:
                self.request_chain.discard(request_id)

        except Exception as e:
            print(f"Error in handle_request: {e}", file=sys.stderr)
            traceback.print_exc(file=sys.stderr)
            return None

    def forward_request(self, data) -> Optional[bytes]:
        if self.is_self_reference:
            target_host, target_port = self.FALLBACK_DNS
        else:
            target_host, target_port = self.forwarder_host, self.forwarder_port

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(5.0)
                sock.connect((target_host, target_port))
                sock.send(data)
                return sock.recv(512)

        except socket.timeout:
            print(
                f"Timeout: Forwarder {target_host}:{target_port} did not respond",
                file=sys.stderr)

            if not self.is_self_reference and (target_host,
                                               target_port) != self.FALLBACK_DNS:
                print(
                    f"Trying fallback DNS {self.FALLBACK_DNS[0]}:{self.FALLBACK_DNS[1]}",
                    file=sys.stderr)
                try:
                    with socket.socket(socket.AF_INET,
                                       socket.SOCK_DGRAM) as sock:
                        sock.settimeout(5.0)
                        sock.connect(self.FALLBACK_DNS)
                        sock.send(data)
                        return sock.recv(512)
                except:
                    pass

        except Exception as e:
            print(f"Error forwarding request: {e}", file=sys.stderr)

        return None

    def extract_cnames_from_response(self, response: bytes) -> List[
        Tuple[str, str]]:
        cnames = []
        try:
            i = 12

            while i < len(response):
                length = response[i]
                if length == 0:
                    i += 5
                    break
                i += length + 1

            while i < len(response) - 12:
                try:
                    name = decode_dns_name(response, i)

                    while i < len(response):
                        if response[i] == 0:
                            i += 1
                            break
                        elif response[i] & 0xC0 == 0xC0:
                            i += 2
                            break
                        else:
                            i += response[i] + 1

                    if i + 10 > len(response):
                        break

                    record_type = struct.unpack('!H', response[i:i + 2])[0]
                    i += 8  # type + class + TTL
                    data_len = struct.unpack('!H', response[i:i + 2])[0]
                    i += 2

                    if record_type == 5 and i + data_len <= len(response):
                        canonical_name = decode_dns_name(response, i)
                        cnames.append((name, canonical_name))
                        print(f"Found CNAME: {name} -> {canonical_name}",
                              file=sys.stderr)

                    i += data_len

                except Exception:
                    break
        except Exception:
            pass

        return cnames

    def cache_response_with_cname(self, response: bytes, key: Tuple):
        try:
            query_name, query_type, query_class = key
            cnames = self.extract_cnames_from_response(response)

            for alias, canonical in cnames:
                self.cache.set_cname(alias, canonical)

            if query_type == 1 and cnames:
                canonical = self.cache.get_canonical(query_name)
                canonical_key = (canonical, query_type, query_class)
                answer_data = extract_answer_data(response)

                a_records = []
                for record in answer_data:
                    try:
                        offset = 0
                        while offset < len(record):
                            if record[offset] == 0 or record[
                                offset] & 0xC0 == 0xC0:
                                break
                            offset += record[offset] + 1

                        if record[offset] & 0xC0 == 0xC0:
                            offset += 2
                        else:
                            offset += 1

                        if offset + 2 <= len(record):
                            r_type = \
                            struct.unpack('!H', record[offset:offset + 2])[0]
                            if r_type == 1:  # A record
                                a_records.append(record)
                    except:
                        pass

                if a_records:
                    ttl = get_ttl_from_response(response)
                    self.cache.set(canonical_key, {
                        'data': a_records,
                        'expires': time.time() + ttl,
                        'original_ttl': ttl,
                        'cached_at': time.time()
                    })
                    print(f"Cached A records for canonical name: {canonical}",
                          file=sys.stderr)
            else:
                answer_data = extract_answer_data(response)
                if answer_data:
                    ttl = get_ttl_from_response(response)
                    self.cache.set(key, {
                        'data': answer_data,
                        'expires': time.time() + ttl,
                        'original_ttl': ttl,
                        'cached_at': time.time()
                    })

        except Exception as e:
            print(f"Error caching response with CNAME: {e}", file=sys.stderr)
            traceback.print_exc(file=sys.stderr)

    def build_response_with_cname(self, query_header: bytes, alias: str,
                                  canonical: str, cached_entry: Dict,
                                  query_type: int, query_class: int) -> bytes:
        try:
            time_cached = time.time() - cached_entry['cached_at']
            current_ttl = max(0,
                              int(cached_entry['original_ttl'] - time_cached))

            header = (query_header[:2] + b'\x81\x80' +
                      struct.pack('!HH', 1, 1 + len(cached_entry['data'])) +
                      b'\x00\x00\x00\x00')

            question_section = encode_name(alias) + struct.pack('!HH',
                                                                query_type,
                                                                query_class)

            cname_record = encode_name(alias)
            cname_record += struct.pack('!HH', 5,
                                        query_class)
            cname_record += struct.pack('!L', current_ttl)
            canonical_encoded = encode_name(canonical)
            cname_record += struct.pack('!H',
                                        len(canonical_encoded)) + canonical_encoded

            # A-записи с обновлённым TTL
            answer_section = cname_record
            for answer in cached_entry['data']:
                updated = answer[:4] + struct.pack('!L', current_ttl) + answer[
                    8:]
                answer_section += updated

            return header + question_section + answer_section

        except Exception as e:
            print(f"Error building response with CNAME: {e}", file=sys.stderr)
            return build_error_response(query_header)

    def build_response_from_cache(self, query_header: bytes,
                                  cached_entry: Dict, key: Tuple) -> bytes:
        """Построение ответа из кэша с актуальным TTL"""
        try:
            time_cached = time.time() - cached_entry['cached_at']
            current_ttl = max(0,
                              int(cached_entry['original_ttl'] - time_cached))

            query_name, query_type, query_class = key
            answer_count = len(cached_entry['data'])

            # Заголовок
            header = (query_header[:2] + b'\x81\x80' +
                      struct.pack('!HH', 1, answer_count) +
                      b'\x00\x00\x00\x00')

            # Секция вопросов
            question_section = encode_name(query_name) + struct.pack('!HH',
                                                                     query_type,
                                                                     query_class)

            # Обновление TTL в ответах
            answer_section = b''
            for answer in cached_entry['data']:
                answer_section += answer[:4] + struct.pack('!L',
                                                           current_ttl) + answer[
                                      8:]

            return header + question_section + answer_section

        except Exception as e:
            print(f"Error building response from cache: {e}", file=sys.stderr)
            return build_error_response(query_header)