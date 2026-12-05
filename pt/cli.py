import argparse

def main():
    parser = argparse.ArgumentParser(
        prog="pt", description="Poket security toolkit"
    )
    
    sub = parser.add_subparsers(dest="command", required=True)
    
    audit = sub.add_parser("audit", help="Audit a website's security")
    audit.add_argument("target", help="Domain, e.g. example.com")
    
    recon = sub.add_parser("recon", help="Find subdomains of a domain")
    recon.add_argument("target", help="Domain, e.g. example.com")
    
    sub.add_parser("map", help="Map devices on the local network")
    
    args = parser.parse_args()
    
    if args.command == "audit":
        print(f"[audit] target: {args.target}")
    elif args.command == "recon":
        print(f"[recon] target {args.target}")
    elif args.command == "map":
        print("[map] scanning local network")
        
if __name__ == "__main__":
    main()