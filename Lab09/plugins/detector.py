# plugins/detector.py


def detect_event(ip_counts, threshold):
    alerts = []

    for ip, count in ip_counts.items():
        if count <= threshold:
            continue
        alerts.append((ip, count))

    return alerts


if __name__ == "__main__":
    test_data = {"10.0.0.1": 5, "10.0.0.2": 2}
    print(detect_event(test_data, 3))
