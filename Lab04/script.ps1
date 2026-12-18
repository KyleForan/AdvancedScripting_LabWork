# ThreatHunter_template.ps1 (Student Starter)
# COMPH2705 - Week 5 SOC Lab (Year 2)

$LOG_FILE     = "log.txt"
$MALWARE_FILE = "malware.ps1"
$PROC_FILE    = "fake_process.csv"
$REPORT_FILE = "soc_report.txt"

# counters (update these in each function)
$encoded_alerts = 0
$process_alerts = 0
$persist_alerts = 0


function detect_encoded_command {
  Write-Host "`n[Task] Detect EncodedCommand in log.txt"

  $hits = Select-String "EncodedCommand" $LOG_FILE

  if ($hits) {
    $script:encoded_alerts = 1
    Write-Host "[ALERT] EncodedCommand found!"
    Write-Host $hits[0].Line
  } else {
    Write-Host "[OK] No EncodedCommand found"
  }

}

function detect_suspicious_process {
  Write-Host "`n[Task] Detect suspicious processes (Temp/AppData)"

  $rows = Import-Csv $PROC_FILE

  $sus = $rows | Where-Object { $_.Path -like "*Temp*" -or $_.Path -like "*AppData*" }

  if ($sus) {

    $script:process_alerts = 1
    Write-Host "[ALERT] Suspicious process found:"
    $sus | Format-Table Name, PID, CPU, Path

  } else {
    Write-Host "[OK] No suspicious process found"
  }
}

function detect_persistence {
  Write-Host "`n[Task] Detect persistence indicator in malware.ps1"

  $hits = Select-String "CurrentVersion\\Run" $MALWARE_FILE

  if ($hits) {
    Write-Host "$script:persist_alerts = 1"
    Write-Host "[ALERT] Persistence indicator found (Run key)!"
    Write-Host $hits[0].Line
  } else {
    Write-Host "[OK] No persistence indicator found"
  }
}

function generate_report {
  Write-Host "`n=============================="
  Write-Host "SOC REPORT (Week 5 - Template)"
  Write-Host "=============================="

  # TODO:
  # Print the counters:
  Write-Host "EncodedCommand alert:  $encoded_alerts"
  Write-Host "Suspicious process:    $process_alerts"
  Write-Host "Persistence indicator: $persist_alerts"
  #
  # Calculate total alerts:
  $total = $encoded_alerts + $process_alerts + $persist_alerts
  #
  # Print a simple result:
  if ($total -ge 2) { 
    $result = "High" 
    Write-Host "High suspicion" 
  }
  elseif ($total -eq 1) { 
    $result = "Medium" 
    Write-Host "Medium suspicion" 
  }
  else { 
    $result = "Low" 
    Write-Host "Low suspicion" 
  }

  Write-Host "==============================`n"
  
  $reportPath = Join-Path $PSScriptRoot "soc_report.txt"

  "SOC REPORT" | Out-File $reportPath
  "EncodedCommand alert: $encoded_alerts" | Out-File $reportPath -Append
  "Suspicious process: $process_alerts" | Out-File $reportPath -Append
  "Persistence indicator: $persist_alerts" | Out-File $reportPath -Append
  "Risk level: $result" | Out-File $reportPath -Append

  Write-Host "$reportPath written"
  
}


# Main workflow (do not change)
detect_encoded_command
detect_suspicious_process
detect_persistence
generate_report
