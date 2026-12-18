# plugins/enrichment.py


def enrich_ip(ip: str):
    if ip.startswith("192.168.") or ip.startswith("10."):
        return "internal"
    else:
        return "external"


if __name__ == "__main__":
    test_ips = [
        "192.168.1.10",
        "10.0.0.5",
        "8.8.8.8",
    ]

    print("Ip Enrichment Results:\n")

    for ip in test_ips:
        result = enrich_ip(ip)
        print(f"{ip} -> {result}")
