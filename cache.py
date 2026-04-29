import time
import json
import sys
from typing import Dict, Tuple, Optional


class DNSCache:

    def __init__(self, cache_file: Optional[str] = None):
        self.cache: Dict = {}
        self.cname_map: Dict[str, str] = {}
        self.cache_file = cache_file
        self._load_cache()

    def _load_cache(self):
        if self.cache_file:
            try:
                with open(self.cache_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)

                    cache_data = data.get('cache', {})
                    for key_str, value in cache_data.items():
                        parts = key_str.split('|')
                        if len(parts) == 3:
                            domain, qtype, qclass = parts
                            key = (domain, int(qtype), int(qclass))

                            self.cache[key] = {
                                'data': [bytes.fromhex(d) for d in
                                         value['data']],
                                'expires': value['expires'],
                                'original_ttl': value['original_ttl'],
                                'cached_at': value['cached_at']
                            }

                    self.cname_map = data.get('cname_map', {})

                print(f"Cache loaded from {self.cache_file}", file=sys.stderr)
                print(f"  Cache entries: {len(self.cache)}", file=sys.stderr)
                print(f"  CNAME mappings: {len(self.cname_map)}",
                      file=sys.stderr)

            except FileNotFoundError:
                print(f"No existing cache file found", file=sys.stderr)
            except json.JSONDecodeError as e:
                print(f"Error parsing cache file (invalid JSON): {e}",
                      file=sys.stderr)
            except Exception as e:
                print(f"Error loading cache: {e}", file=sys.stderr)

    def save_cache(self):
        if self.cache_file:
            try:
                cache_data = {}
                for key, value in self.cache.items():
                    domain, qtype, qclass = key
                    key_str = f"{domain}|{qtype}|{qclass}"

                    cache_data[key_str] = {
                        'data': [d.hex() for d in value['data']],
                        'expires': value['expires'],
                        'original_ttl': value['original_ttl'],
                        'cached_at': value['cached_at']
                    }

                data = {
                    'cache': cache_data,
                    'cname_map': self.cname_map,
                    'version': '1.0',
                    'saved_at': time.time()
                }

                with open(self.cache_file, 'w', encoding='utf-8') as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)

            except Exception as e:
                print(f"Error saving cache: {e}", file=sys.stderr)

    def get(self, key: Tuple) -> Optional[Dict]:
        if key in self.cache:
            entry = self.cache[key]
            if entry['expires'] > time.time():
                return entry
            else:
                del self.cache[key]
        return None

    def get_canonical(self, domain: str) -> str:
        visited = set()
        current = domain.lower()

        while current in self.cname_map:
            if current in visited:
                print(f"Warning: CNAME loop detected for {domain}",
                      file=sys.stderr)
                break
            visited.add(current)
            current = self.cname_map[current]

        return current

    def set_cname(self, alias: str, canonical: str):
        alias_lower = alias.lower().rstrip('.')
        canonical_lower = canonical.lower().rstrip('.')

        if alias_lower != canonical_lower:
            self.cname_map[alias_lower] = canonical_lower
            print(f"CNAME mapping: {alias_lower} -> {canonical_lower}",
                  file=sys.stderr)

    def get_cname_target(self, domain: str) -> Optional[str]:
        return self.cname_map.get(domain.lower().rstrip('.'))

    def set(self, key: Tuple, data: Dict):
        self.cache[key] = data

    def cleanup_expired(self):
        current_time = time.time()
        expired_keys = [key for key, value in self.cache.items()
                        if value['expires'] <= current_time]
        for key in expired_keys:
            del self.cache[key]

        if expired_keys:
            print(f"Cleaned up {len(expired_keys)} expired entries",
                  file=sys.stderr)
