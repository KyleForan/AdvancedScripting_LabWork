#!/usr/bin/env bash

AUTH_LOG="$1"
ACCESS_LOG="$2"
IOC_FILE="$3"

BRUTE_THRESHOLD=5
SCAN_THRESHOLD=20

brute_alerts=0
scan_alerts=0
ioc_hits=0
top_attacker="N/A"

RED="\033[0;31m"
BLUE="\033[0;34m"
RST="\033[m"

# rg "Failed password" logs/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr

detect_bruteforce() {
  echo -e "\n[*] Scanning for Brute Force Logins\n"
  local results;

  results=$( \
    rg "Failed password" $AUTH_LOG | \
    awk '{print $(NF-3)}' | \
    sort | uniq -c | sort -n \
  )

  while read -r count ip
  do
    if [[ $count -ge $BRUTE_THRESHOLD ]]
    then
      echo -e "$RED[ALERT]$RST $BLUE$count$RST Brute force attempts detected from $BLUE$ip$RST"
      brute_alerts=$((brute_alerts+1))
      top_attacker="$ip"
    fi
  done <<< "$results"
}

detect_web_scanning() {
  echo -e "\n[*] Scanning for Web Scanning\n"
  local results;

  results="$( \
    awk '$9 == 404 {print $1} ' logs/access_lab.log \
    | sort | uniq -c | sort -nr \
    )"

  while read -r count ip
  do
    if [[ $count -ge $SCAN_THRESHOLD ]]
    then

      echo -e "$RED[ALERT]$RST $BLUE$count$RST 404 responses detected from $BLUE$ip$RST"
      scan_alerts=$((scan_alerts + 1))

    fi 
  done <<< "$results"
}

detect_ioc_hits() {
  echo -e "\n[*] Scanning for IOC Hits\n"
  
  while read -r ip
  do
    if rg -q "$ip" "$AUTH_LOG" || rg -q "$ip" "$ACCESS_LOG"
    then
      echo -e "$RED[ALERT]$RST IOC Hit from $BLUE$ip$RST"

      ioc_hits=$((ioc_hits+1))
    fi
  done < "$IOC_FILE"
}

generate_report() {

    echo ""
    echo "================================="
    echo "        MINI SOC REPORT"
    echo "================================="
    echo "Brute Force Alerts       : $brute_alerts"
    echo "Web Scanners Detected    : $scan_alerts"
    echo "IOC Matches              : $ioc_hits"
    echo "Top Attacker IP          : $top_attacker"
    echo "================================="

}

main() {
  if [ $# -ne 3 ]; then
    echo "Usage: $0 auth.log access_lab.log ioc.txt"
    exit 1
  fi

  detect_bruteforce
  detect_web_scanning
  detect_ioc_hits
  generate_report
}

main "$@"
