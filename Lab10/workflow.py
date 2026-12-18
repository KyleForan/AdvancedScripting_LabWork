from collections import defaultdict
import random


def load_logs(filename):
    with open(filename, "r") as f:
        return [line.strip() for line in f if line.strip()]


def parse_log_line(line):
    parts = line.split()
    return {"ip": parts[0], "action": parts[1], "status": parts[2]}


def detect_triggers(logs, threshold=3):
    failed_counts = defaultdict(int)

    for line in logs:
        entry = parse_log_line(line)
        if entry["action"] == "LOGIN" and entry["status"] == "FAILED":
            failed_counts[entry["ip"]] += 1

    triggers = []
    for ip, count in failed_counts.items():
        if count >= threshold:
            triggers.append({"ip": ip, "failed_count": count})

    return triggers


def enrich_ip(ip: str):
    if random.random() < 0.3:
        return None

    known_bad_ips = {"172.16.0.9"}
    internal_prefixes = ("192.168.", "10.")

    if ip in known_bad_ips:
        return {
            "ip": ip,
            "category": "known_bad",
            "location": "external",
        }
    elif ip.startswith(internal_prefixes):
        return {
            "ip": ip,
            "category": "internal",
            "location": "internal",
        }
    else:
        return {
            "ip": ip,
            "category": "unknown",
            "location": "external",
        }


def enrich_with_retries(ip, max_retries=3):
    for i in range(max_retries):
        result = enrich_ip(ip)

        if result != None:
            return result

        print(f"Failed attempt {i+1}/{max_retries}")


def decision_engine(trigger, enriched):
    if enriched["category"] == "known_bad":
        return "high risk"
    elif enriched["category"] == "internal":
        return "medium risk"
    else:
        return "low risk"


def respond(decision: str, ip: str):
    if decision == "high risk":
        return f"BLOCK IP {ip} AND ALERT SOC"
    elif decision == "medium risk":
        return f"ESCALATE IP {ip} for investigation"
    else:
        return f"LOG IP {ip} for monitoring"


def logging(
    ip, failed_count, enriched, decision, action, filename="./workflow_log.txt"
):
    with open(filename, "a") as file:
        file.write(f"IP: {ip}\n")
        file.write(f"Failed logins: {failed_count}\n")
        file.write(f"Enrichment: {enriched}\n")
        file.write(f"Decision: {decision}\n")
        file.write(f"Action: {action}\n")
        file.write("-" * 40 + "\n")

    print(f"Report written to {filename}")


if __name__ == "__main__":
    logs = load_logs("access.log")
    triggers = detect_triggers(logs)

    print("Detected triggers:")
    for item in triggers:
        print(item)

    print("Enrichment results:")
    for item in triggers:
        ip = item["ip"]
        enriched = enrich_with_retries(ip)

        if enriched == None:
            decision = "manual_review"
            action = f"ESCALATE IP {ip} for manual review due to enrichment failure"
        else:
            decision = decision_engine(item, enriched)
            action = respond(decision, ip)

        print(f"IP: {ip}")
        print(f"Failed logins: {item['failed_count']}")
        print(f"Enrichment: {enriched}")
        print(f"Decision: {decision}")
        print(f"Action: {action}")
        print("-" * 40)

        logging(ip, item["failed_count"], enriched, decision, action)
