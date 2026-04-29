import argparse
import sys
from server import DNSServer


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument('-p', '--port', type=int, default=53,
                        help='UDP port to listen on (default: 53)')
    parser.add_argument('-f', '--forwarder', type=str, default='8.8.8.8:53',
                        help='Forwarder address (IP:port or IP, default: 8.8.8.8:53)')
    parser.add_argument('-c', '--cache-file', type=str, default=None,
                        help='Cache file for persistence (JSON format, e.g., cache.json)')
    parser.add_argument('--max-depth', type=int, default=10,
                        help='Maximum recursion depth to prevent loops (default: 10)')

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
        print("\n" + "=" * 60)
        print("Server stopped by user")

        server.cache.save_cache()

        print("=" * 60)
        sys.exit(0)


if __name__ == '__main__':
    main()