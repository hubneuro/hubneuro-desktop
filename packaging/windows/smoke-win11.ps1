<#
.SYNOPSIS
  Automated smoke test for HubNeuro Desktop Windows 11 lab candidate artifacts (portable ZIP + Inno Setup).

.DESCRIPTION
  Verifies SHA-256 checksums (when -ChecksumsPath is supplied), checks Windows Defender /
  SmartScreen posture READ-ONLY (without weakening protection), validates BOTH release
  artifacts when supplied (portable ZIP and per-user Inno Setup installer), stages/installs
  into paths containing Cyrillic characters and spaces, tests `hub.exe skills`,
  `hub.exe doctor --json`, GUI launch with DX11 verification in `app.log`, synthetic SQLite
  `v7 -> v8 -> v9` migration, transactional rollback on migration failure with byte-exact `.bak`
  recovery, CLI Undo conflict refusal + CRLF preservation, and clean uninstall preserving
  user database state.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\packaging\windows\smoke-win11.ps1 `
    -ArchivePath .\hubneuro-desktop-windows-x64.zip `
    -InstallerPath .\HubNeuro-Desktop-0.1.0-setup-x64.exe `
    -ChecksumsPath .\SHA256SUMS.txt
#>
[CmdletBinding()]
param(
    [ValidateSet("Acceptance", "Quick")]
    [string]$Mode = "Acceptance",
    [ValidateSet("LabTwoExe", "ReleaseWithNotices")]
    [string]$PackageContract = "LabTwoExe",
    [string]$ArchivePath = "",
    [string]$InstallerPath = "",
    [string]$ExtractedDir = "",
    [string]$ChecksumsPath = "",
    [string]$FixtureV7DbPath = "",
    [string]$SummaryPath = "",
    [ValidateRange(2, 60)]
    [int]$LaunchTimeoutSeconds = 6,
    [switch]$Headless
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$script:ExpectedSkillIds = @(
    "app-starter",
    "coding-helper",
    "copywriting-ru",
    "docs-summary",
    "folder-organizer",
    "general-assistant",
    "media-creator",
    "script-automation",
    "sql-databases",
    "table-analysis",
    "task-planning",
    "telegram-bot",
    "testing-debug",
    "web-landing",
    "web-research"
)
$script:SummaryChecks = New-Object System.Collections.Generic.List[object]
$script:SummaryArtifacts = New-Object System.Collections.Generic.List[object]
$script:SawHeadlessOrNonInteractive = $false
$script:RunStatus = "failed"
$script:RunError = ""

# Deterministic synthetic SQLite v7 fixture (full v1..v7 schema matching storage.rs, page_size=1024):
# - session #1: "Лабораторная сессия v7"
# - message #1: "Проверка миграции v7 -> v8" (local_only=1)
# - checkpoint #1 + checkpoint_files: a.txt (CRLF "line1\r\nline2\r\n", after_sha256 for "line1\r\nline2\r\nchanged\r\n")
# Current candidate (feb28ef) migrates this atomically v7 -> v8 -> v9.
$EmbeddedValidV7GzipBase64 = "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"
$ExpectedAfterBytes = [System.Text.Encoding]::ASCII.GetBytes("line1`r`nline2`r`nchanged`r`n")
$ExpectedBeforeBytes = [System.Text.Encoding]::ASCII.GetBytes("line1`r`nline2`r`n")
$ExpectedManualBytes = [System.Text.Encoding]::ASCII.GetBytes("line1`r`nMANUAL`r`n")

# Deterministic synthetic broken v7 SQLite DB: checkpoints lacks session_id so
# ALTER TABLE checkpoints ADD COLUMN change_set_id succeeds inside the transaction,
# then CREATE INDEX idx_checkpoints_change_set(session_id, change_set_id, id) fails
# mid-transaction, proving atomic rollback back to user_version = 7.
$EmbeddedFailV7GzipBase64 = "H4sIAAAAAAAC/wsO9MksSVVIyy/KTSxRMGZgYWBkZHBQUGBgYGCGYhhgAmIWJD4jELMz4AfMDHpzZ/CCNDNzMTDHAIlRMAoGJQhgYhPX1maMLElMykktLswBZov44tTC0tS8ZHQus3OQq2OIq0KIo5OPqwKapEZeYm6qDpCn2ajIyC6urMzYxAk2MzkjNTm7ID8zr6QYicmEYhaShIIGlwIQZKYoePqFuLq7BikEBHn6OgZFKni7Rio4hob4e/oB9fq6+oXogFUWl6QWxCMp9/MPUfAL9fGBypbm5iYWVSqEuEaEwKW4NEF5EyVXj4JRMApGDBjN/6NgFIxcAAD4AipWAAwAAA=="

$script:DefenderChecked = $false

function Assert-Condition {
    param(
        [bool]$Condition,
        [string]$Message
    )
    if (-not $Condition) {
        throw "SMOKE_FAIL: $Message"
    }
}

function Add-SummaryCheck {
    param(
        [string]$Name,
        [string]$Status,
        [string]$Detail
    )
    $safeDetail = Sanitize-SummaryText -Text $Detail
    $script:SummaryChecks.Add([pscustomobject]@{
        name   = $Name
        status = $Status
        detail = $safeDetail
    }) | Out-Null
}

function Sanitize-SummaryText {
    param(
        [string]$Text
    )
    if ($null -eq $Text) { return "" }
    $clean = $Text
    foreach ($secretLike in @($env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA, $env:COMPUTERNAME, $env:USERNAME)) {
        if (-not [string]::IsNullOrEmpty($secretLike) -and $secretLike.Length -ge 2) {
            $clean = $clean.Replace($secretLike, "<redacted>")
        }
    }
    $altPrefix = 'sk-' + 'or-' + 'v1-'
    $clean = [regex]::Replace($clean, "(hub_sk_[0-9a-fA-F]{12,}|Bearer\s+[A-Za-z0-9._\-]{16,}|$altPrefix|-----BEGIN [A-Z ]*PRIVATE KEY-----)", "<redacted-secret>")
    return $clean
}

function Assert-NoSecrets {
    param(
        [string]$Text,
        [string]$Label
    )
    $altPrefix = 'sk-' + 'or-' + 'v1-'
    $secretPattern = "(hub_sk_[0-9a-fA-F]{12,}|Bearer\s+[A-Za-z0-9._\-]{16,}|$altPrefix|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
    Assert-Condition (-not [regex]::IsMatch($Text, $secretPattern)) "Secret-like token detected in $Label"
}

function Invoke-ProcessCaptured {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$Label
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $quoted = foreach ($arg in $Arguments) {
        if ($arg -match '[\s"]') {
            '"' + ($arg -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
        }
        else {
            $arg
        }
    }
    $psi.Arguments = ($quoted -join ' ')

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $null = $proc.Start()
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    $code = $proc.ExitCode

    # Scan BOTH streams for secrets BEFORE any error throw or log output.
    Assert-NoSecrets -Text $stdout -Label "$Label (stdout)"
    Assert-NoSecrets -Text $stderr -Label "$Label (stderr)"

    return [pscustomobject]@{
        ExitCode = $code
        StdOut   = $stdout
        StdErr   = $stderr
    }
}

function Resolve-ExpectedHash {
    param(
        [string]$SumsFile,
        [string]$FileName
    )
    $lines = Get-Content -LiteralPath $SumsFile -Encoding UTF8
    $matchesList = New-Object System.Collections.Generic.List[string]
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ($trimmed -eq "") {
            continue
        }
        $match = [regex]::Match($trimmed, '^([0-9a-fA-F]{64})\s+\*?(.+)$')
        if ($match.Success) {
            $rawEntry = $match.Groups[2].Value.Trim() -replace '^\./', '' -replace '^\.\\', ''
            # Exact filename match only (reject directory prefixes / basename collisions).
            if ($rawEntry.Equals($FileName, [System.StringComparison]::OrdinalIgnoreCase)) {
                $matchesList.Add($match.Groups[1].Value.ToLowerInvariant()) | Out-Null
            }
        }
    }
    if ($matchesList.Count -eq 0) {
        throw "SMOKE_FAIL: Exact hash entry for '$FileName' not found in '$SumsFile'"
    }
    if ($matchesList.Count -gt 1) {
        throw "SMOKE_FAIL: Duplicate hash entries ($($matchesList.Count)) for '$FileName' in '$SumsFile'"
    }
    return $matchesList[0]
}

function Test-ArtifactChecksumAndSize {
    param(
        [string]$FilePath,
        [string]$SumsPath,
        [string]$Kind,
        [long]$MinBytes,
        [long]$MaxBytes
    )
    $item = Get-Item -LiteralPath $FilePath
    $fileName = $item.Name
    Assert-Condition ($item.Length -ge $MinBytes -and $item.Length -le $MaxBytes) "Artifact $fileName size $($item.Length) outside allowed range [$MinBytes, $MaxBytes]"
    $actualHash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($SumsPath -eq "") {
        Assert-Condition ($Mode -ne "Acceptance") "Acceptance mode requires -ChecksumsPath for $fileName"
        Write-Host "[WARN] -ChecksumsPath not provided (Quick mode); skipping SHA-256 verification for $fileName"
        Add-SummaryCheck -Name "checksum:$Kind" -Status "skipped" -Detail "Quick mode without ChecksumsPath"
    }
    else {
        $resolvedSums = (Resolve-Path -LiteralPath $SumsPath).Path
        $expectedHash = Resolve-ExpectedHash -SumsFile $resolvedSums -FileName $fileName
        Assert-Condition ($actualHash -eq $expectedHash) "SHA-256 mismatch for $fileName (expected $expectedHash, got $actualHash)"
        Write-Host "[OK] SHA-256 verified: $fileName ($actualHash)"
        Add-SummaryCheck -Name "checksum:$Kind" -Status "pass" -Detail "sha256 exact unique match"
    }
    $script:SummaryArtifacts.Add([pscustomobject]@{
        kind             = $Kind
        file_name        = $fileName
        size_bytes       = [long]$item.Length
        sha256           = $actualHash
        signature_status = "pending"
    }) | Out-Null
    return $actualHash
}

function Test-SmartScreenAndDefender {
    param(
        [string]$FilePath,
        [string]$Label
    )
    # Read-only posture check: NEVER weakens Defender, SmartScreen, or ExecutionPolicy.
    if (-not $script:DefenderChecked) {
        $script:DefenderChecked = $true
        $mpCmd = Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue
        if ($null -ne $mpCmd) {
            try {
                $mp = Get-MpComputerStatus
                Write-Host "[INFO] Defender read-only posture: AMServiceEnabled=$($mp.AMServiceEnabled), AntivirusEnabled=$($mp.AntivirusEnabled), RealTimeProtectionEnabled=$($mp.RealTimeProtectionEnabled)"
                if (-not $mp.RealTimeProtectionEnabled) {
                    Write-Host "[WARN] Defender Real-Time Protection appears disabled on this host (do NOT disable it for testing)"
                }
            }
            catch {
                Write-Host "[WARN] Could not query Get-MpComputerStatus read-only: $($_.Exception.Message)"
            }
        }
        else {
            Write-Host "[WARN] Get-MpComputerStatus unavailable; record Defender/SmartScreen status manually"
        }
    }

    $sig = Get-AuthenticodeSignature -LiteralPath $FilePath
    $status = [string]$sig.Status
    $subject = if ($null -ne $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "none" }
    if ($status -eq "Valid") {
        Write-Host "[OK] Authenticode Valid for ${Label}: $subject"
    }
    elseif ($status -eq "NotSigned") {
        Write-Host "[WARN] Authenticode NotSigned for $Label (unsigned lab candidate: SmartScreen prompt expected; do NOT disable SmartScreen or Defender)"
    }
    else {
        throw "SMOKE_FAIL: Invalid Authenticode signature status '$status' for $Label (subject=$subject)"
    }

    $zoneStream = Get-Item -LiteralPath $FilePath -Stream Zone.Identifier -ErrorAction SilentlyContinue
    if ($null -ne $zoneStream) {
        Write-Host "[INFO] Zone.Identifier ADS present on $Label (read-only check; not auto-unblocked)"
    }
    $leaf = [System.IO.Path]::GetFileName($FilePath)
    foreach ($art in $script:SummaryArtifacts) {
        if ($art.file_name -eq $leaf) {
            $art.signature_status = $status
        }
    }
    Add-SummaryCheck -Name "signature:$Label" -Status $(if ($status -eq "Valid") { "pass" } else { "warn" }) -Detail $status
}

function Expand-GzipBase64ToFile {
    param(
        [string]$Base64Text,
        [string]$OutputPath
    )
    $compressed = [System.Convert]::FromBase64String($Base64Text)
    $inStream = New-Object System.IO.MemoryStream(, $compressed)
    try {
        $gzipStream = New-Object System.IO.Compression.GZipStream($inStream, [System.IO.Compression.CompressionMode]::Decompress)
        try {
            $outStream = [System.IO.File]::Create($OutputPath)
            try {
                $gzipStream.CopyTo($outStream)
            }
            finally {
                $outStream.Dispose()
            }
        }
        finally {
            $gzipStream.Dispose()
        }
    }
    finally {
        $inStream.Dispose()
    }
}

function Get-SqliteUserVersion {
    param(
        [string]$DbPath
    )
    $fs = [System.IO.File]::Open($DbPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        Assert-Condition ($fs.Length -ge 100) "SQLite file too small ($($fs.Length) bytes): $DbPath"
        $header = New-Object byte[] 100
        $read = $fs.Read($header, 0, 100)
        Assert-Condition ($read -eq 100) "Could not read SQLite header from $DbPath"
        $magic = [System.Text.Encoding]::ASCII.GetString($header, 0, 16)
        Assert-Condition ($magic -eq "SQLite format 3`0") "Invalid SQLite header magic in $DbPath"
        # SQLite user_version lives at offset 60..64 (big-endian uint32).
        return ([uint32]$header[60] -shl 24) -bor ([uint32]$header[61] -shl 16) -bor ([uint32]$header[62] -shl 8) -bor [uint32]$header[63]
    }
    finally {
        $fs.Dispose()
    }
}

function Test-BytesEqual {
    param(
        [byte[]]$Left,
        [byte[]]$Right
    )
    if ($Left.Length -ne $Right.Length) {
        return $false
    }
    for ($i = 0; $i -lt $Left.Length; $i++) {
        if ($Left[$i] -ne $Right[$i]) {
            return $false
        }
    }
    return $true
}

function Invoke-DoctorAndParse {
    param(
        [string]$CliExe,
        [string]$DbPath,
        [string]$Label = "doctor"
    )
    $res = Invoke-ProcessCaptured -FilePath $CliExe -Arguments @("doctor", "--json", "--db-path", $DbPath) -Label $Label
    $exitCode = $res.ExitCode
    $stdout = $res.StdOut
    if ($exitCode -notin @(0, 1)) {
        throw "SMOKE_FAIL: [$Label] hub.exe doctor --json exited unexpectedly with code $exitCode (stderr_len=$($res.StdErr.Length))"
    }
    try {
        $json = $stdout | ConvertFrom-Json
    }
    catch {
        throw "SMOKE_FAIL: [$Label] hub.exe doctor --json produced invalid JSON (exit=$exitCode, stderr_len=$($res.StdErr.Length))"
    }
    Assert-Condition ($json.PSObject.Properties.Name -contains "checks") "[$Label] hub.exe doctor --json missing checks property"
    Assert-Condition ($json.checks -is [System.Array]) "[$Label] hub.exe doctor --json checks property is not an array"
    Assert-Condition ($json.PSObject.Properties.Name -contains "schema_version") "[$Label] hub.exe doctor --json missing schema_version property"
    Assert-Condition ($json.schema_version -ge 1) "[$Label] hub.exe doctor --json invalid schema_version"
    return [pscustomobject]@{
        ExitCode = $exitCode
        Json     = $json
    }
}

function Test-AppRuntimeAndLog {
    param(
        [string]$Label,
        [string]$StageDir,
        [string]$IsoLocalAppData,
        [string]$IsoAppData,
        [string]$IsoUserProfile,
        [int]$TimeoutSeconds,
        [switch]$IsHeadless
    )
    $appExe = Join-Path $StageDir "HubNeuro.exe"
    $cliExe = Join-Path $StageDir "hub.exe"
    $hasCli = Test-Path -LiteralPath $cliExe
    Assert-Condition (Test-Path -LiteralPath $appExe) "[$Label] Missing HubNeuro.exe in $StageDir"

    Test-SmartScreenAndDefender -FilePath $appExe -Label "$Label/HubNeuro.exe"
    if ($hasCli) {
        Test-SmartScreenAndDefender -FilePath $cliExe -Label "$Label/hub.exe"
    }

    New-Item -ItemType Directory -Force -Path $IsoLocalAppData, $IsoAppData, $IsoUserProfile | Out-Null
    $env:LOCALAPPDATA = $IsoLocalAppData
    $env:APPDATA = $IsoAppData
    $env:USERPROFILE = $IsoUserProfile

    # 1. Verify CLI skills output (UTF-8 Cyrillic + exact 15 expected skill IDs) when hub.exe is present.
    if ($hasCli) {
        $skillsRes = Invoke-ProcessCaptured -FilePath $cliExe -Arguments @("skills") -Label "$Label/skills"
        Assert-Condition ($skillsRes.ExitCode -eq 0) "[$Label] hub.exe skills exited with code $($skillsRes.ExitCode)"
        $skillsOutput = $skillsRes.StdOut
        Assert-Condition ($skillsOutput -match "Встроенные скиллы \(15\):") "[$Label] hub.exe skills header must report exactly 15 bundled skills"
        foreach ($skillId in $script:ExpectedSkillIds) {
            $idPattern = '(?m)(^|\s|[(\[`])' + [regex]::Escape($skillId) + '($|\s|[)\]`:])'
            Assert-Condition ([regex]::IsMatch($skillsOutput, $idPattern)) "[$Label] hub.exe skills missing expected skill ID '$skillId'"
        }
        Add-SummaryCheck -Name "skills:$Label" -Status "pass" -Detail "15/15 expected skill IDs verified"
        Write-Host "[OK] [$Label] hub.exe skills passed (15/15 expected IDs, exit 0)"

        # 2a. Negative clean-start doctor check on non-existent state.db (must report db_missing, NOT db_ok).
        $dbDir = Join-Path $IsoAppData "hubneuro"
        New-Item -ItemType Directory -Force -Path $dbDir | Out-Null
        $missingDb = Join-Path $dbDir "missing-clean-start.db"
        if (Test-Path -LiteralPath $missingDb) {
            Remove-Item -LiteralPath $missingDb -Force
        }
        $cleanDoctor = Invoke-DoctorAndParse -CliExe $cliExe -DbPath $missingDb -Label "$Label/doctor-clean"
        $cleanSqlite = $cleanDoctor.Json.checks | Where-Object { $_.id -eq "sqlite" } | Select-Object -First 1
        Assert-Condition ($null -ne $cleanSqlite) "[$Label] clean-start doctor missing sqlite check"
        Assert-Condition ($cleanSqlite.code -eq "db_missing") "[$Label] clean-start doctor must report db_missing for non-existent DB (got code='$($cleanSqlite.code)', status='$($cleanSqlite.status)')"
        Add-SummaryCheck -Name "doctor_clean:$Label" -Status "pass" -Detail "sqlite=db_missing on clean start"
        Write-Host "[OK] [$Label] clean-start doctor --json reported sqlite code=db_missing (not mistaken for db_ok)"

        # 2b. Verify positive doctor check only when a real pre-existing closed DB is present.
        $existingDb = Join-Path $dbDir "state.db"
        if (Test-Path -LiteralPath $existingDb) {
            $preDoctor = Invoke-DoctorAndParse -CliExe $cliExe -DbPath $existingDb -Label "$Label/doctor-existing"
            $preSqlite = $preDoctor.Json.checks | Where-Object { $_.id -eq "sqlite" } | Select-Object -First 1
            Assert-Condition ($preDoctor.ExitCode -eq 0) "[$Label] doctor on existing DB exited $($preDoctor.ExitCode)"
            Assert-Condition ($null -ne $preSqlite -and $preSqlite.status -eq "pass" -and $preSqlite.code -eq "db_ok") "[$Label] doctor on existing DB must return pass/db_ok"
            Assert-Condition ($preSqlite.message_ru -match "v9" -and $preSqlite.message_ru -match "quick_check") "[$Label] doctor on existing DB missing v9/quick_check confirmation"
            Add-SummaryCheck -Name "doctor_existing:$Label" -Status "pass" -Detail "sqlite=pass/db_ok (v9, quick_check)"
            Write-Host "[OK] [$Label] doctor --json verified existing closed DB (pass/db_ok, v9, quick_check)"
        }
    }

    # 3. Launch GUI from Cyrillic path with spaces.
    $sessionId = (Get-Process -Id $PID).SessionId
    $hasInteractiveDesktop = [Environment]::UserInteractive -and ($sessionId -ne 0)
    $guiProcess = Start-Process -FilePath $appExe -WorkingDirectory $StageDir -PassThru
    try {
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        if ($IsHeadless) {
            $script:SawHeadlessOrNonInteractive = $true
            Write-Host "[WARN] [$Label] -Headless specified: skipping MainWindowHandle/title verification (Acceptance mode will NOT return WIN11_SMOKE_OK)"
            Add-SummaryCheck -Name "gui_window:$Label" -Status "headless_skipped" -Detail "explicit -Headless"
            Start-Sleep -Seconds $TimeoutSeconds
            $guiProcess.Refresh()
            Assert-Condition (-not $guiProcess.HasExited) "[$Label] hubneuro-app.exe exited prematurely with code $($guiProcess.ExitCode)"
        }
        elseif (-not $hasInteractiveDesktop) {
            $script:SawHeadlessOrNonInteractive = $true
            Write-Host "[WARN] [$Label] Non-interactive desktop detected (UserInteractive=$([Environment]::UserInteractive), SessionId=$sessionId): MainWindowHandle verification skipped (Acceptance mode will NOT return WIN11_SMOKE_OK)."
            Add-SummaryCheck -Name "gui_window:$Label" -Status "headless_skipped" -Detail "non-interactive session"
            Start-Sleep -Seconds $TimeoutSeconds
            $guiProcess.Refresh()
            Assert-Condition (-not $guiProcess.HasExited) "[$Label] hubneuro-app.exe exited prematurely with code $($guiProcess.ExitCode)"
        }
        else {
            $windowVerified = $false
            $windowHandle = [IntPtr]::Zero
            $windowTitle = ""
            while ((Get-Date) -lt $deadline) {
                Start-Sleep -Milliseconds 250
                $guiProcess.Refresh()
                Assert-Condition (-not $guiProcess.HasExited) "[$Label] hubneuro-app.exe exited prematurely with code $($guiProcess.ExitCode)"
                $windowHandle = $guiProcess.MainWindowHandle
                $windowTitle = [string]$guiProcess.MainWindowTitle
                if ($windowHandle -ne [IntPtr]::Zero -and $windowTitle -match "HubNeuro") {
                    $windowVerified = $true
                    break
                }
            }
            Assert-Condition $windowVerified "[$Label] hubneuro-app.exe did not present a visible 'HubNeuro' window within ${TimeoutSeconds}s (MainWindowHandle=$windowHandle, MainWindowTitle='$windowTitle')"
            Add-SummaryCheck -Name "gui_window:$Label" -Status "pass" -Detail "visible HubNeuro window verified"
            Write-Host "[OK] [$Label] GUI window verified (HWND=0x$($windowHandle.ToInt64().ToString('X')), Title='$windowTitle', PID=$($guiProcess.Id))"
            Start-Sleep -Seconds 2
            $guiProcess.Refresh()
            Assert-Condition (-not $guiProcess.HasExited) "[$Label] hubneuro-app.exe crashed shortly after window creation with code $($guiProcess.ExitCode)"
        }
        Write-Host "[OK] [$Label] hubneuro-app.exe stayed alive (PID $($guiProcess.Id))"
    }
    finally {
        if ($null -ne $guiProcess) {
            try {
                if (-not $guiProcess.HasExited) {
                    $null = $guiProcess.CloseMainWindow()
                    if (-not $guiProcess.WaitForExit(3000)) {
                        Stop-Process -Id $guiProcess.Id -Force -ErrorAction SilentlyContinue
                        $guiProcess.WaitForExit(3000) | Out-Null
                    }
                }
            }
            catch {
                # Ignore cleanup races.
            }
        }
    }

    # 4. Inspect structured JSONL startup diagnostics log (DX11 + OS + no panics/secrets).
    $logPath = Join-Path $IsoLocalAppData "HubNeuro\logs\app.log"
    Assert-Condition (Test-Path -LiteralPath $logPath) "[$Label] Startup log not created at $logPath"
    $logLines = @(Get-Content -LiteralPath $logPath -Encoding UTF8 | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $events = @()
    foreach ($ln in $logLines) {
        try {
            $obj = $ln | ConvertFrom-Json -ErrorAction Stop
            if ($obj.schema -eq 1) { $events += $obj }
        }
        catch {
            throw "SMOKE_FAIL: [$Label] app.log contains non-JSONL line"
        }
    }
    $startupEvt = $events | Where-Object { $_.event -eq "startup" } | Select-Object -First 1
    Assert-Condition ($null -ne $startupEvt) "[$Label] app.log missing typed startup event"
    Assert-Condition ($startupEvt.os -eq "windows") "[$Label] app.log startup os must be windows"
    Assert-Condition ($startupEvt.graphics_backend -eq "dx11") "[$Label] app.log startup graphics_backend must be dx11"
    $panicEvt = $events | Where-Object { $_.event -eq "panic_observed" } | Select-Object -First 1
    Assert-Condition ($null -eq $panicEvt) "[$Label] panic_observed event detected in app.log"
    $logText = Get-Content -LiteralPath $logPath -Raw -Encoding UTF8
    Assert-NoSecrets -Text $logText -Label "$Label/app.log"

    $gpuEvt = $events | Where-Object { $_.event -eq "gpu_window_initialized" } | Select-Object -First 1
    if ($null -ne $gpuEvt) {
        Write-Host "[OK] [$Label] GPU window initialization recorded in app.log"
    }
    else {
        throw "SMOKE_FAIL: [$Label] app.log missing gpu_window_initialized (DX11 window initialization not confirmed)"
    }
}

function Test-MigrationRollbackAndUndo {
    param(
        [string]$CliExe,
        [string]$WorkDir,
        [string]$ExternalV7Fixture
    )
    New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
    $usingEmbedded = ($ExternalV7Fixture -eq "")

    # A. Positive migration: synthetic v7 -> v8 -> v9 with backup copy.
    $validDb = Join-Path $WorkDir "synthetic-v7.db"
    $validBackup = "$validDb.v7.bak"
    if ($usingEmbedded) {
        Expand-GzipBase64ToFile -Base64Text $EmbeddedValidV7GzipBase64 -OutputPath $validDb
    }
    else {
        $resolvedFixture = (Resolve-Path -LiteralPath $ExternalV7Fixture).Path
        Copy-Item -LiteralPath $resolvedFixture -Destination $validDb -Force
    }
    Copy-Item -LiteralPath $validDb -Destination $validBackup -Force
    $verBefore = Get-SqliteUserVersion -DbPath $validDb
    Assert-Condition ($verBefore -eq 7) "Expected synthetic fixture user_version=7 before migration, got $verBefore"

    # Trigger explicit forward migration via normal Storage::open (hub.exe history),
    # because `hub.exe doctor --json` is strictly read-only (`Phase 13E`).
    $migrateRes = Invoke-ProcessCaptured -FilePath $CliExe -Arguments @("history", "--db-path", $validDb) -Label "migration-v7-to-v9-open"
    Assert-Condition ($migrateRes.ExitCode -eq 0) "hub.exe history failed while migrating v7->v9 (exit $($migrateRes.ExitCode))"

    $doctorOk = Invoke-DoctorAndParse -CliExe $CliExe -DbPath $validDb -Label "migration-v7-to-v9"
    $sqliteCheck = $doctorOk.Json.checks | Where-Object { $_.id -eq "sqlite" } | Select-Object -First 1
    Assert-Condition ($doctorOk.ExitCode -eq 0) "hub.exe doctor --json exited $($doctorOk.ExitCode) after v7->v9 migration"
    Assert-Condition ($null -ne $sqliteCheck) "hub.exe doctor --json missing sqlite check after v7->v9 migration"
    Assert-Condition ($sqliteCheck.status -eq "pass") "Expected sqlite status=pass after v7->v9 migration, got '$($sqliteCheck.status)'"
    Assert-Condition ($sqliteCheck.code -eq "db_ok") "Expected sqlite code=db_ok after v7->v9 migration, got '$($sqliteCheck.code)'"
    Assert-Condition ($sqliteCheck.message_ru -match "v9") "Expected sqlite message_ru to report schema v9"
    Assert-Condition ($sqliteCheck.message_ru -match "quick_check") "Expected sqlite message_ru to confirm quick_check"
    $verAfter = Get-SqliteUserVersion -DbPath $validDb
    Assert-Condition ($verAfter -eq 9) "Expected user_version=9 after migration, got $verAfter"
    Add-SummaryCheck -Name "sqlite_migration_v7_v9" -Status "pass" -Detail "v7->v9, pass/db_ok, quick_check"
    Write-Host "[OK] SQLite migration v7 -> v9 verified (user_version $verBefore -> $verAfter, quick_check ok)"

    if ($usingEmbedded) {
        $historyRes = Invoke-ProcessCaptured -FilePath $CliExe -Arguments @("history", "--db-path", $validDb) -Label "migration-history"
        Assert-Condition ($historyRes.ExitCode -eq 0) "hub.exe history failed after v7->v9 migration (exit $($historyRes.ExitCode))"
        Assert-Condition ($historyRes.StdOut -match "Лабораторная сессия v7") "Migrated session missing from hub.exe history"

        $receiptsRes = Invoke-ProcessCaptured -FilePath $CliExe -Arguments @("receipts", "--db-path", $validDb) -Label "migration-receipts"
        Assert-Condition ($receiptsRes.ExitCode -eq 0) "hub.exe receipts failed after v7->v9 migration (exit $($receiptsRes.ExitCode))"
        Assert-Condition ($receiptsRes.StdOut -match "a\.txt") "Migrated checkpoint receipt missing from hub.exe receipts"
        Add-SummaryCheck -Name "migrated_history_receipts" -Status "pass" -Detail "session and receipt preserved"
        Write-Host "[OK] Migrated v9 history and receipts preserved"

        # C. CLI Undo conflict refusal + clean Undo with byte-exact CRLF preservation.
        $wsDir = Join-Path $WorkDir "Проект проверка 2026"
        New-Item -ItemType Directory -Force -Path $wsDir | Out-Null
        $targetFile = Join-Path $wsDir "a.txt"

        [System.IO.File]::WriteAllBytes($targetFile, $ExpectedManualBytes)
        $conflictRes = Invoke-ProcessCaptured -FilePath $CliExe -Arguments @("undo", "1", "--workspace", $wsDir, "--db-path", $validDb) -Label "undo-conflict"
        Assert-Condition ($conflictRes.ExitCode -ne 0) "Expected non-zero exit when undoing over manual edit, got 0"
        Assert-Condition (($conflictRes.StdOut + "`n" + $conflictRes.StdErr) -match "изменён вручную") "Expected conflict message from hub.exe undo"
        $afterConflictBytes = [System.IO.File]::ReadAllBytes($targetFile)
        Assert-Condition (Test-BytesEqual -Left $afterConflictBytes -Right $ExpectedManualBytes) "Manual edit was overwritten on conflict!"
        Add-SummaryCheck -Name "cli_undo_conflict" -Status "pass" -Detail "refused overwrite, disk untouched"
        Write-Host "[OK] CLI Undo conflict protection verified (disk untouched)"

        [System.IO.File]::WriteAllBytes($targetFile, $ExpectedAfterBytes)
        $undoRes = Invoke-ProcessCaptured -FilePath $CliExe -Arguments @("undo", "1", "--workspace", $wsDir, "--db-path", $validDb) -Label "undo-clean"
        Assert-Condition ($undoRes.ExitCode -eq 0) "Expected exit 0 for clean hub.exe undo, got $($undoRes.ExitCode)"
        $restoredBytes = [System.IO.File]::ReadAllBytes($targetFile)
        Assert-Condition (Test-BytesEqual -Left $restoredBytes -Right $ExpectedBeforeBytes) "Restored file did not preserve exact CRLF bytes!"
        Add-SummaryCheck -Name "cli_undo_crlf" -Status "pass" -Detail "byte-exact CRLF restored"
        Write-Host "[OK] CLI Undo clean restore verified (CRLF preserved byte-for-byte)"
    }
    else {
        Write-Host "[INFO] Custom -FixtureV7DbPath supplied: skipping built-in session/receipt/undo fixture assertions"
    }

    # B. Failed v7 -> v9 migration must roll back transactionally to v7 with code=db_open_failed.
    $failDb = Join-Path $WorkDir "broken-v7.db"
    $failBackup = "$failDb.v7.bak"
    Expand-GzipBase64ToFile -Base64Text $EmbeddedFailV7GzipBase64 -OutputPath $failDb
    Copy-Item -LiteralPath $failDb -Destination $failBackup -Force
    $origFailHash = (Get-FileHash -LiteralPath $failBackup -Algorithm SHA256).Hash.ToLowerInvariant()
    $failVerBefore = Get-SqliteUserVersion -DbPath $failDb
    Assert-Condition ($failVerBefore -eq 7) "Expected broken v7 fixture user_version=7, got $failVerBefore"

    # Trigger attempted migration via normal Storage::open; it must fail and roll back to v7.
    $failOpenRes = Invoke-ProcessCaptured -FilePath $CliExe -Arguments @("history", "--db-path", $failDb) -Label "migration-fail-v7-open"
    Assert-Condition ($failOpenRes.ExitCode -ne 0) "Expected non-zero exit from hub.exe history on broken v7 migration, got 0"
    $failOpenVer = Get-SqliteUserVersion -DbPath $failDb
    Assert-Condition ($failOpenVer -eq 7) "Broken v7->v9 migration via Storage::open did not roll back user_version (got $failOpenVer)!"

    # Read-only doctor must report fail/db_open_failed without mutating the v7 file.
    $doctorFail = Invoke-DoctorAndParse -CliExe $CliExe -DbPath $failDb -Label "migration-fail-v7"
    $failSqliteCheck = $doctorFail.Json.checks | Where-Object { $_.id -eq "sqlite" } | Select-Object -First 1
    Assert-Condition ($doctorFail.ExitCode -eq 1) "Expected exit 1 on failed v7->v9 migration, got $($doctorFail.ExitCode)"
    Assert-Condition ($null -ne $failSqliteCheck) "Missing sqlite check on broken v7 migration"
    Assert-Condition ($failSqliteCheck.status -eq "fail") "Expected sqlite status=fail on broken v7 migration, got '$($failSqliteCheck.status)'"
    Assert-Condition ($failSqliteCheck.code -eq "db_open_failed") "Expected sqlite code=db_open_failed on broken v7 migration, got '$($failSqliteCheck.code)'"
    $failVerAfter = Get-SqliteUserVersion -DbPath $failDb
    Assert-Condition ($failVerAfter -eq 7) "Broken v7->v9 migration did not roll back user_version (got $failVerAfter)!"

    Copy-Item -LiteralPath $failBackup -Destination $failDb -Force
    $restoredFailHash = (Get-FileHash -LiteralPath $failDb -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-Condition ($restoredFailHash -eq $origFailHash) "Backup recovery hash mismatch ($restoredFailHash != $origFailHash)"
    Add-SummaryCheck -Name "sqlite_rollback_v7" -Status "pass" -Detail "fail/db_open_failed, stayed v7, .bak verified"
    Write-Host "[OK] Failed v7 -> v9 migration returned db_open_failed, rolled back to v7, and recovered byte-for-byte from .bak"

    # Note: v9 compatibility warning check (older client refuses v9 with UnsupportedSchemaVersion).
    Write-Host "[NOTE] Do NOT open migrated v9 state.db with older clients (< SCHEMA_VERSION 9, including v8); GUI PatchPreview live diff remains a manual checklist step."
    return $validDb
}

function Write-SanitizedSummary {
    param(
        [string]$TargetPath
    )
    if ($TargetPath -eq "") {
        $TargetPath = Join-Path (Get-Location).Path "win11-smoke-summary.json"
    }
    $summaryObj = [pscustomobject]@{
        mode                = $Mode
        package_contract    = $PackageContract
        status              = $script:RunStatus
        headless_flag       = [bool]$Headless
        headless_or_non_gui = [bool]$script:SawHeadlessOrNonInteractive
        timestamp_utc       = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
        error               = (Sanitize-SummaryText -Text $script:RunError)
        artifacts           = @($script:SummaryArtifacts)
        checks              = @($script:SummaryChecks)
    }
    $json = $summaryObj | ConvertTo-Json -Depth 6
    $json = Sanitize-SummaryText -Text $json
    Assert-NoSecrets -Text $json -Label "summary-json"
    $parent = [System.IO.Path]::GetDirectoryName($TargetPath)
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    [System.IO.File]::WriteAllText($TargetPath, $json + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "[INFO] Sanitized summary saved: $([System.IO.Path]::GetFileName($TargetPath)) (status=$($script:RunStatus))"
}

if ($Mode -eq "Acceptance") {
    Assert-Condition ($ArchivePath -ne "" -and $InstallerPath -ne "") "Acceptance mode requires BOTH -ArchivePath and -InstallerPath"
    Assert-Condition ($ChecksumsPath -ne "") "Acceptance mode requires -ChecksumsPath"
    Assert-Condition (Test-Path -LiteralPath $ChecksumsPath) "Checksums file not found: $ChecksumsPath"
}
else {
    Assert-Condition ($ArchivePath -ne "" -or $InstallerPath -ne "" -or $ExtractedDir -ne "") "Pass -ArchivePath, -InstallerPath, and/or -ExtractedDir"
}

$TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("HubNeuro Тест 2026 " + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
$OrigLocalAppData = $env:LOCALAPPDATA
$OrigAppData = $env:APPDATA
$OrigUserProfile = $env:USERPROFILE
$InstalledUninstaller = ""
$MigrationDbPath = ""
$FinalExitCode = 1

try {
    New-Item -ItemType Directory -Force -Path $TempRoot | Out-Null
    $PrimaryCliExe = ""

    # --- 1. Portable ZIP snapshot ---
    if ($ArchivePath -ne "") {
        $resolvedArchive = (Resolve-Path -LiteralPath $ArchivePath).Path
        $null = Test-ArtifactChecksumAndSize -FilePath $resolvedArchive -SumsPath $ChecksumsPath -Kind "portable-zip" -MinBytes (1MB) -MaxBytes (150MB)

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($resolvedArchive)
        try {
            $expectedRootSet = if ($PackageContract -eq "ReleaseWithNotices") {
                @("hubneuro.exe", "license", "third_party_notices")
            }
            else {
                @("hubneuro.exe")
            }
            $seenEntries = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            Assert-Condition ($zip.Entries.Count -gt 0) "Archive is empty"
            foreach ($entry in $zip.Entries) {
                $name = $entry.FullName
                Assert-Condition (-not $name.EndsWith("/") -and -not $name.EndsWith("\")) "Directory entry forbidden inside release archive: $name"
                Assert-Condition (-not $name.Contains("/") -and -not $name.Contains("\")) "Nested path forbidden inside release archive: $name"
                Assert-Condition ($seenEntries.Add($name)) "Duplicate entry in release archive: $name"
                $lower = $name.ToLowerInvariant()
                Assert-Condition ($expectedRootSet -contains $lower) "Unexpected file inside release archive for contract '$PackageContract': $name"
                if ($lower -eq "hubneuro.exe") {
                    Assert-Condition ($entry.Length -ge 1MB -and $entry.Length -le 100MB) "HubNeuro.exe size $($entry.Length) outside allowed range"
                }
            }
            foreach ($req in $expectedRootSet) {
                Assert-Condition ($seenEntries.Contains($req)) "Release archive missing required file for contract '$PackageContract': $req"
            }
            Add-SummaryCheck -Name "zip_contract" -Status "pass" -Detail "$PackageContract ($($zip.Entries.Count) exact root entries)"
            Write-Host "[OK] Portable ZIP exact contract '$PackageContract' verified ($($zip.Entries.Count) root entries)"
        }
        finally {
            $zip.Dispose()
        }

        $portableDir = Join-Path $TempRoot "Программа с пробелами\Portable"
        New-Item -ItemType Directory -Force -Path $portableDir | Out-Null
        Expand-Archive -LiteralPath $resolvedArchive -DestinationPath $portableDir -Force

        Test-AppRuntimeAndLog `
            -Label "portable-zip" `
            -StageDir $portableDir `
            -IsoLocalAppData (Join-Path $TempRoot "iso-zip\LocalAppData") `
            -IsoAppData (Join-Path $TempRoot "iso-zip\AppData") `
            -IsoUserProfile (Join-Path $TempRoot "iso-zip\UserProfile") `
            -TimeoutSeconds $LaunchTimeoutSeconds `
            -IsHeadless:$Headless

        $PrimaryCliExe = if (Test-Path -LiteralPath (Join-Path $portableDir "hub.exe")) { Join-Path $portableDir "hub.exe" } else { "" }
    }
    elseif ($ExtractedDir -ne "") {
        $resolvedDir = (Resolve-Path -LiteralPath $ExtractedDir).Path
        $portableDir = Join-Path $TempRoot "Программа с пробелами\Extracted"
        New-Item -ItemType Directory -Force -Path $portableDir | Out-Null
        Copy-Item -LiteralPath (Join-Path $resolvedDir "HubNeuro.exe") -Destination $portableDir -Force
        if (Test-Path -LiteralPath (Join-Path $resolvedDir "hub.exe")) {
            Copy-Item -LiteralPath (Join-Path $resolvedDir "hub.exe") -Destination $portableDir -Force
        }

        Test-AppRuntimeAndLog `
            -Label "extracted" `
            -StageDir $portableDir `
            -IsoLocalAppData (Join-Path $TempRoot "iso-ext\LocalAppData") `
            -IsoAppData (Join-Path $TempRoot "iso-ext\AppData") `
            -IsoUserProfile (Join-Path $TempRoot "iso-ext\UserProfile") `
            -TimeoutSeconds $LaunchTimeoutSeconds `
            -IsHeadless:$Headless

        $PrimaryCliExe = if (Test-Path -LiteralPath (Join-Path $portableDir "hub.exe")) { Join-Path $portableDir "hub.exe" } else { "" }
    }

    # --- 2. Synthetic SQLite v7 -> v9 migration, rollback, and CLI Undo/conflict ---
    if ($PrimaryCliExe -ne "") {
        $MigrationDbPath = Test-MigrationRollbackAndUndo `
            -CliExe $PrimaryCliExe `
            -WorkDir (Join-Path $TempRoot "migration-v7-v9") `
            -ExternalV7Fixture $FixtureV7DbPath
    }

    # --- 3. Inno Setup per-user installer snapshot ---
    if ($InstallerPath -ne "") {
        $resolvedInstaller = (Resolve-Path -LiteralPath $InstallerPath).Path
        $null = Test-ArtifactChecksumAndSize -FilePath $resolvedInstaller -SumsPath $ChecksumsPath -Kind "inno-setup" -MinBytes (1MB) -MaxBytes (150MB)
        Test-SmartScreenAndDefender -FilePath $resolvedInstaller -Label "inno-setup/$([System.IO.Path]::GetFileName($resolvedInstaller))"

        $installDir = Join-Path $TempRoot "Программа с пробелами\Установлено"
        $setupLog = Join-Path $TempRoot "inno-setup.log"
        $setupArgs = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER /DIR=`"$installDir`" /TASKS=`"installcli`" /LOG=`"$setupLog`""
        $setupProc = Start-Process -FilePath $resolvedInstaller -ArgumentList $setupArgs -Wait -PassThru
        Assert-Condition ($setupProc.ExitCode -eq 0) "Inno Setup install exited with code $($setupProc.ExitCode) (see $setupLog)"
        Write-Host "[OK] Inno Setup per-user silent install succeeded into Cyrillic path"

        $uninstaller = Join-Path $installDir "unins000.exe"
        Assert-Condition (Test-Path -LiteralPath $uninstaller) "Missing unins000.exe after Inno Setup install"
        $InstalledUninstaller = $uninstaller

        $setupAppData = Join-Path $TempRoot "iso-setup\AppData"
        $setupLocalAppData = Join-Path $TempRoot "iso-setup\LocalAppData"
        $setupUserProfile = Join-Path $TempRoot "iso-setup\UserProfile"
        $setupDbDir = Join-Path $setupAppData "hubneuro"
        New-Item -ItemType Directory -Force -Path $setupDbDir | Out-Null
        $preservedDb = Join-Path $setupDbDir "state.db"

        if ($MigrationDbPath -ne "" -and (Test-Path -LiteralPath $MigrationDbPath)) {
            Copy-Item -LiteralPath $MigrationDbPath -Destination $preservedDb -Force
        }

        Test-AppRuntimeAndLog `
            -Label "inno-setup" `
            -StageDir $installDir `
            -IsoLocalAppData $setupLocalAppData `
            -IsoAppData $setupAppData `
            -IsoUserProfile $setupUserProfile `
            -TimeoutSeconds $LaunchTimeoutSeconds `
            -IsHeadless:$Headless

        if ($PrimaryCliExe -eq "") {
            $PrimaryCliExe = Join-Path $installDir "hub.exe"
            $MigrationDbPath = Test-MigrationRollbackAndUndo `
                -CliExe $PrimaryCliExe `
                -WorkDir (Join-Path $TempRoot "migration-v7-v9") `
                -ExternalV7Fixture $FixtureV7DbPath
            Copy-Item -LiteralPath $MigrationDbPath -Destination $preservedDb -Force
        }

        $preUninstallHash = (Get-FileHash -LiteralPath $preservedDb -Algorithm SHA256).Hash.ToLowerInvariant()
        $uninstProc = Start-Process -FilePath $uninstaller -ArgumentList "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART" -Wait -PassThru
        Assert-Condition ($uninstProc.ExitCode -eq 0) "Inno Setup uninstall exited with code $($uninstProc.ExitCode)"
        $InstalledUninstaller = ""

        # unins000.exe runs a detached helper copy briefly; wait up to 10s for binary removal.
        $waitDeadline = (Get-Date).AddSeconds(10)
        while ((Get-Date) -lt $waitDeadline) {
            if (-not (Test-Path -LiteralPath (Join-Path $installDir "HubNeuro.exe")) -and
                -not (Test-Path -LiteralPath (Join-Path $installDir "hub.exe"))) {
                break
            }
            Start-Sleep -Milliseconds 250
        }
        Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $installDir "HubNeuro.exe"))) "HubNeuro.exe still present after uninstall"
        Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $installDir "hub.exe"))) "hub.exe still present after uninstall"
        Assert-Condition (Test-Path -LiteralPath $preservedDb) "User SQLite database state.db was deleted by uninstall!"
        $postUninstallHash = (Get-FileHash -LiteralPath $preservedDb -Algorithm SHA256).Hash.ToLowerInvariant()
        Assert-Condition ($postUninstallHash -eq $preUninstallHash) "User SQLite database changed during uninstall!"
        Add-SummaryCheck -Name "inno_uninstall_preserve_db" -Status "pass" -Detail "binaries removed, state.db unchanged"
        Write-Host "[OK] Inno Setup uninstall removed binaries and preserved state.db"
    }

    if ($script:SawHeadlessOrNonInteractive) {
        $script:RunStatus = "headless_only"
        Write-Host "WIN11_SMOKE_HEADLESS_ONLY"
        if ($Mode -eq "Acceptance") {
            $script:RunError = "Acceptance mode requires an interactive Windows 11 desktop session (GUI window checks were skipped)"
            $FinalExitCode = 2
        }
        else {
            $FinalExitCode = 0
        }
    }
    else {
        $script:RunStatus = "ok"
        Write-Host "WIN11_SMOKE_OK"
        $FinalExitCode = 0
    }
}
catch {
    $script:RunStatus = "failed"
    $script:RunError = [string]$_
    Write-Error (Sanitize-SummaryText -Text ([string]$_))
    $FinalExitCode = 1
}
finally {
    try {
        Write-SanitizedSummary -TargetPath $SummaryPath
    }
    catch {
        Write-Warning "Failed to write sanitized summary: $($_.Exception.Message)"
        if ($FinalExitCode -eq 0) { $FinalExitCode = 1 }
    }
    if ($InstalledUninstaller -ne "" -and (Test-Path -LiteralPath $InstalledUninstaller)) {
        try {
            Start-Process -FilePath $InstalledUninstaller -ArgumentList "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART" -Wait -ErrorAction SilentlyContinue | Out-Null
        }
        catch {
            # Ignore cleanup races.
        }
    }
    $env:LOCALAPPDATA = $OrigLocalAppData
    $env:APPDATA = $OrigAppData
    $env:USERPROFILE = $OrigUserProfile
    if (Test-Path -LiteralPath $TempRoot) {
        Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
exit $FinalExitCode
