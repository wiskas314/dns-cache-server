import time
import pickle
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
                with open(self.cache_file, 'rb') as f:
                    data = pickle.load(f)
                    self.cache = data.get('cache', {})
                    self.cname_map = data.get('cname_map', {})
                print(f"Cache loaded from {self.cache_file}", file=sys.stderr)
                print(f"CNAME mappings loaded: {len(self.cname_map)}", file=sys.stderr)
            except FileNotFoundError:
                print(f"No existing cache file found", file=sys.stderr)
            except Exception as e:
                print(f"Error loading cache: {e}", file=sys.stderr)

    def save_cache(self):
        if self.cache_file:
            try:
                with open(self.cache_file, 'wb') as f:
                    pickle.dump({'cache': self.cache, 'cname_map': self.cname_map}, f)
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
                print(f"Warning: CNAME loop detected for {domain}", file=sys.stderr)
                break
            visited.add(current)
            current = self.cname_map[current]
        return current

    def set_cname(self, alias: str, canonical: str):
        alias_lower = alias.lower().rstrip('.')
        canonical_lower = canonical.lower().rstrip('.')
        if alias_lower != canonical_lower:
            self.cname_map[alias_lower] = canonical_lower
            print(f"CNAME mapping: {alias_lower} -> {canonical_lower}", file=sys.stderr)

    def get_cname_target(self, domain: str) -> Optional[str]:
        return self.cname_map.get(domain.lower().rstrip('.'))

    def set(self, key: Tuple,  Dict):
        self.cache[key] = Dict

    def cleanup_expired(self):
        current_time = time.time()
        expired_keys = [key for key, value in self.cache.items() if value['expires'] <= current_time]
        for key in expired_keys:
            del self.cache[key]