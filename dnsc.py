import argparse
import sys
from server import DNSServer


def main():
    parser = argparse.ArgumentParser(
        description='DNS Caching Server with CNAME support')
    parser.add_argument('-p', '--port', type=int, default=53,
                        help='UDP port to listen on (default: 53)')
    parser.add_argument('-f', '--forwarder', type=str, default='8.8.8.8:53',
                        help='Forwarder address (IP:port)')
    parser.add_argument('-c', '--cache-file', type=str, default=None,
                        help='Cache file for persistence')
    parser.add_argument('--max-depth', type=int, default=10,
                        help='Maximum recursion depth to prevent loops')

    args = parser.parse_args()

    server = DNSServer(
        port=args.port,
        forwarder=args.forwarder,
        cache_file=args.cache_file,
        max_depth=args.max_depth
    )

    try:
        server.run()
    except KeyboardInterrupt:
        print("\nServer stopped by user")
        server.cache.save_cache()
        sys.exit(0)


if __name__ == '__main__':
    main()