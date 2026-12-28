param(
    [string]$Root = "D:\Workspace\AdGuard-OSS-RE",
    [string]$FilePattern = '^0[1-3]-',
    [string]$PhaseId = ""
)

$ErrorActionPreference = "Stop"

# Parse TRACKER.md statuses and depths
$trackerLines = Get-Content (Join-Path $Root "TRACKER.md") -Encoding UTF8
$tracker = @{}
foreach ($line in $trackerLines) {
    if ($line -match '^\|\s*`(\d+\.\d+)`\s*\|\s*[^|]+\|\s*[^|]+\|\s*`([^`]+)`\s*\|\s*`([^`]+)`') {
        $tracker[$matches[1]] = @{
            Status = $matches[2]
            Depth  = $matches[3]
        }
    }
}

$requiredSections = @(
    "### 1. Observed Anchors & Symbol Map",
    "### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts",
    "### 3. Control Flow, State Machine & Diagrams",
    "### 4. Edge Cases, Workarounds & Failure Modes",
    "### 5. Clean-Room Open-Source Design Spec",
    "### 6. Verification Test Vectors & Acceptance Criteria",
    "### 7. UI / AI Studio Contract",
    "### 8. Open Questions, Known Gaps & Hand-Off Notes"
)

$specFiles = Get-ChildItem (Join-Path $Root "specs") -Filter "*.md" | Where-Object { $_.Name -match $FilePattern } | Sort-Object Name

foreach ($sf in $specFiles) {
    $text = Get-Content $sf.FullName -Raw -Encoding UTF8
    $lines = Get-Content $sf.FullName -Encoding UTF8

    # Non-portable brain links
    $brainHits = @($lines | Where-Object { $_ -match 'antigravity[\\/]+brain|\\brain\\|\/brain\/' })

    # Split into micro-phase sections
    $phaseMatches = [regex]::Matches($text, '(?m)^## Micro-Phase `(\d+\.\d+)`')
    $totalUnmappedRaw = 0
    $totalMermaid = 0
    $mismatches = @()
    $missingSections = @()
    $phaseSummary = @()

    for ($i = 0; $i -lt $phaseMatches.Count; $i++) {
        $pid_ = $phaseMatches[$i].Groups[1].Value
        if ($PhaseId -ne "" -and $pid_ -ne $PhaseId) { continue }
        $start = $phaseMatches[$i].Index
        $end = if ($i + 1 -lt $phaseMatches.Count) { $phaseMatches[$i + 1].Index } else { $text.Length }
        $sec = $text.Substring($start, $end - $start)

        # Mermaid count inside this phase
        $mCount = ([regex]::Matches($sec, '```mermaid')).Count
        $totalMermaid += $mCount

        # Status / Depth check against TRACKER.md
        $cardStatus = ""
        $cardDepth = ""
        if ($sec -match '(?m)^-\s+\*\*Status:\*\*\s+`([^`]+)`\s+\|\s+\*\*Depth:\*\*\s+`([^`]+)`') {
            $cardStatus = $matches[1]
            $cardDepth = $matches[2]
        }
        if ($tracker.ContainsKey($pid_)) {
            $t = $tracker[$pid_]
            if ($cardStatus -ne $t.Status -or $cardDepth -ne $t.Depth) {
                $mismatches += "${pid_}: card=($cardStatus | $cardDepth) vs tracker=($($t.Status) | $($t.Depth))"
            }
        } else {
            $mismatches += "${pid_}: missing from TRACKER.md"
        }

        # Missing required sections
        $missing = @()
        foreach ($req in $requiredSections) {
            if ($sec -notmatch [regex]::Escape($req)) {
                $missing += $req
            }
        }
        if ($missing.Count -gt 0) {
            $missingSections += "${pid_}: missing $($missing.Count) sections ($($missing -join ', '))"
        }

        # Check unmapped FUN_/DAT_/LAB_ outside the Symbol Map section (### 1. ... until ### 2.)
        $secWithoutMap = $sec
        if ($sec -match '(?s)(### 1\. Observed Anchors & Symbol Map.*?)(\r?\n### 2\.)') {
            $secWithoutMap = $sec.Substring($sec.IndexOf($matches[2]))
        }
        $rawOutside = [regex]::Matches($secWithoutMap, '\b(FUN_[0-9a-fA-F]+|DAT_[0-9a-fA-F]+|LAB_[0-9a-fA-F]+)\b')
        $rawUnique = @($rawOutside | ForEach-Object { $_.Value } | Sort-Object -Unique)
        $totalUnmappedRaw += $rawOutside.Count

        $phaseSummary += "  $pid_ | mermaid=$mCount | raw_outside_map=$($rawOutside.Count) (unique=$($rawUnique.Count)) | missing_sec=$($missing.Count)"
    }

    Write-Output "================================================================"
    Write-Output "FILE: $($sf.Name)"
    Write-Output "  Phases: $($phaseMatches.Count) | Mermaid total: $totalMermaid | Non-portable brain links: $($brainHits.Count)"
    Write-Output "  Raw FUN/DAT/LAB outside Symbol Map: $totalUnmappedRaw | Tracker mismatches: $($mismatches.Count) | Phases w/ missing sections: $($missingSections.Count)"
    foreach ($ps in $phaseSummary) { Write-Output $ps }
    if ($mismatches.Count -gt 0) {
        Write-Output "  MISMATCHES:"
        foreach ($m in $mismatches) { Write-Output "    - $m" }
    }
    if ($missingSections.Count -gt 0) {
        Write-Output "  MISSING SECTIONS:"
        foreach ($ms in $missingSections) { Write-Output "    - $ms" }
    }
    if ($brainHits.Count -gt 0) {
        Write-Output "  BRAIN LINKS:"
        foreach ($bh in $brainHits) { Write-Output "    - $bh" }
    }
}
