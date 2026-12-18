# ============================================
# script.ps1
# Week 6 Lab – Threat Intelligence Script
# ============================================

$apiKey=""

$headers = @{
  "x-apikey"=$apiKey
}

$global:ip_alerts = 0


# ============================================
# Function 1: Check IP Reputation
# ============================================

function check_ip_reputation(){
  $ips = Get-Content ip_list.txt

  foreach($ip in $ips){

    Write-Host ""
    Write-Host "Checking IP: $ip"

    # Call VirusTotal API

    $response = Invoke-RestMethod `
    -Method GET `
    -Uri "https://www.virustotal.com/api/v3/ip_addresses/$ip" `
    -Headers $headers


    # ===============================
    # TASK 1:
    # Get malicious score
    # ===============================

    # Write your code below:
    $malicious = $response.data.attributes.last_analysis_stats.malicious
    Write-Host "Malicious score: $malicious"



    # ===============================
    # TASK 2:
    # If malicious score > 0
    # increase alert counter
    # ===============================

    # Write your code below:
    if ($malicious -gt 0) {
      Write-Host "Alert malicious IP detected" -ForegroundColor Red
      $global:ip_alerts++
    } else {
      Write-Host "Safe" -ForegroundColor Green
    }



    Start-Sleep 1

  }

}


# ============================================
# Function 2: Generate SOC Report
# ============================================

function generate_report(){

  $ips = Get-Content ip_list.txt

  $total = $ips.Count


  Write-Host ""
  Write-Host "SOC REPORT"
  Write-Host "----------"


  # ===============================
  # TASK 3:
  # Show total IP checked
  # ===============================

  # Write your code below:

  Write-Host "Ips checked: $total"


  # ===============================
  # TASK 4:
  # Show total alerts
  # ===============================

  # Write your code below:
  
  Write-Host "Ip alerts: $global:ip_alerts"



  # ===============================
  # TASK 5:
  # Determine Risk Level
  # ===============================

  # Write your code below:
  
  if($ip_alerts -ge 2){
    $risk="High"
  }
  elseif($ip_alerts -eq 1){
    $risk="Medium"
  }
  else{
    $risk="Low"
  }

  Write-Host "Risk Level: $risk"


  # ===============================
  # TASK 6:
  # Save report to threat_report.txt
  # ===============================

  # Write your code below:

  "=== REPORT ===" | Out-File threat_report.txt 
  "Total IP Checked: $total" | Out-File threat_report.txt -Append
  "Total alerts: $ip_alerts" | Out-File threat_report.txt -Append
  "Risk Level: $risk" | Out-File threat_report.txt -Append

  Write-Host "report saved to threat_report.txt"


}


# Run functions

check_ip_reputation

generate_report
