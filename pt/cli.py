import argparse
from pt import audit, netmap


def main():
    parser = argparse.ArgumentParser(
        prog="ptk", description="Pocket security toolkit"
    )

    sub = parser.add_subparsers(dest="command", required=True)

    audit_cmd = sub.add_parser("audit", help="Audit a website's security")
    audit_cmd.add_argument("target", help="Domain, e.g. example.com")

    recon = sub.add_parser("recon", help="Find subdomains of a domain")
    recon.add_argument("target", help="Domain, e.g. example.com")

    map_cmd = sub.add_parser("map", help="Map devices on the local network")
    map_cmd.add_argument(
        "--network",
        help="Network to scan, e.g. 192.168.1.0/24 (default: auto-detect)",
    )

    args = parser.parse_args()

    if args.command == "audit":
        audit.run(args.target)
    elif args.command == "recon":
        print(f"[recon] target: {args.target}")
    elif args.command == "map":
        netmap.run(args.network)


if __name__ == "__main__":
    main()