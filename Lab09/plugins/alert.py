# plugins/alert.py


def send_alerts(ip: str, count: int, ip_type: str):
    print("ALERT DETECTED")
    print(f"IP: {ip}")
    print(f"Request Count: {count}")
    print(f"Type: {ip_type}")
    print()


if __name__ == "__main__":
    test_alerts = [
        ("10.0.0.1", 5, "internal"),
        ("8.8.8.8", 12, "external"),
    ]

    for ip, count, type in test_alerts:
        send_alerts(ip, count, type)
