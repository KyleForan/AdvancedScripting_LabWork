# pipeline.py

import json
from plugins import parser, detector, enrichment, alert
from collections import Counter


def run_pipeline():

    # Step 1: Load config
    with open("./config.json") as file:
        config = json.load(file)

    # Step 2: Read logs
    with open("./logs/access.log") as file:
        lines = file.read().splitlines()

    # Step 3: Parse logs
    parsed_data = []

    for line in lines:
        parsed = parser.parse_log(line)
        if parsed:
            parsed_data.append(parsed)

    # Step 4: Count IP activity
    ip_counts = Counter([el["ip"] for el in parsed_data])

    # Step 5: Detect
    alerts = detector.detect_event(ip_counts, config["threshold"])

    # Step 6: Enrich + Alert
    for ip, count in alerts:
        ip_type = enrichment.enrich_ip(ip)
        alert.send_alerts(ip, count, ip_type)


if __name__ == "__main__":
    run_pipeline()
