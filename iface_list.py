# list_ifaces.py
# Run this inside your venv to list interfaces Scapy can see (and their IPv4 if available)

from scapy.all import get_if_list, get_if_addr
import sys

def main():
    try:
        ifaces = get_if_list()
    except Exception as e:
        print("ERROR calling get_if_list():", e, file=sys.stderr)
        return

    print("Scapy interfaces found:", len(ifaces))
    for i in ifaces:
        # try to get an IPv4 address for the interface (may raise)
        try:
            ip = get_if_addr(i)
        except Exception:
            ip = "(no IP / not available)"
        print(f"- {i}    {ip}")

if __name__ == "__main__":
    main()
