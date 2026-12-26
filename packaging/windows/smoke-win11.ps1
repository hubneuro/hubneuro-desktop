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
    [string]$ArchivePath = "",
    [string]$InstallerPath = "",
    [string]$ExtractedDir = "",
    [string]$ChecksumsPath = "",
    [string]$FixtureV7DbPath = "",
    [ValidateRange(2, 60)]
    [int]$LaunchTimeoutSeconds = 6,
    [switch]$Headless
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# Deterministic synthetic SQLite v7 fixture (full v1..v7 schema matching storage.rs, page_size=1024):
# - session #1: "Лабораторная сессия v7"
# - message #1: "Проверка миграции v7 -> v8" (local_only=1)
# - checkpoint #1 + checkpoint_files: a.txt (CRLF "line1\r\nline2\r\n", after_sha256 for "line1\r\nline2\r\nchanged\r\n")
# Current candidate (feb28ef) migrates this atomically v7 -> v8 -> v9.
$EmbeddedValidV7GzipBase64 = "H4sIAAAAAAAC/+1dS2zcxhkml5JWK1l+xLEZJ5ZFWVWlrVf2rh6xBKFJZYlJDSuyowdsAwlYajmSaO2Sa5IrS2gNZGUraQ5F21uKPpNL0ZvbIoBRNG7Rovc1WrQ9tJcgaC899AUfmhz687Ukd7mUFKj1Y/9Pq13O/MOZ4czOcv5v/vk59+q0bBBuSdXyosENUU0UTVNf4DiKok7A/2nKw3H4b/KFafiPU9E4QZ3+7jvNcJBgfmuGTzEfMw+YfzB/Y/7KfMj8mfmjHY1AIPYOJ82xeuIovB07DG9P74e3p/bB24F2eGtvNUeuOSpbmA5zIDM/pOCFQCAeTVymW6nXh450NjWVv12+U/5x+d79N8p37m9anx/A0de5+6Xy+/dL8H4XAmtn9Q3FWCGGnB24oWqrekHMkqwqEYmQgk7I6nK+gzL/zfHPML+nmH8xf4EPBALx2GM/w/Qksisku1pQZcXQ22NMZyJPdF1cJno7DQEdArKq6Pb9/5cUvBAIxGOGF+g4legSmxIijGfdEBWj/H2YEtwr/wRmA2+Uf1a+w5V/Xr5b/qk1X3gTju7C5IAbeIFbG4X7P22O/4BWj0AgGgbW/J/WqNjfY9+jNfoatsj/GptJJs52dtK3ew1xMUfcWZn72TQ5y0/M89z8xLlpnnNjuf42DiBL3PmZef5lfpa7NHv+lYnZq9wF/io3sTB/8fwMnPgKPzOfslI68zvBd8bMxXluZmF6mpvlX+Jn+ZlJfs5NpvfLUpK7OMNN8dM8FD45MTc5McXbWWlqjnDz/JX5Sg52fFZVDKIYoSKNiAaRBKCUq0u3E+TUrJgTVCW3UVu9Kf6liYXpeS7dlrwUa2FPnaKvWi2lX88BVS3o5HqRKNnqIBNotyphvyLmSQpCyc0O2mr9W3k7T+f63c9YMBcndtetb8hGeJtVdHFBU9XQpsuDkl4vPvep2rpYkOolaEua4z9G/ZOKbcHbj+Dvicetg81xtqeH3lq2vgE+Lcl32Br4HvgED3Mg6gYphOXjSIv5vKhthH1FioqkKiRipHGTX+QnL3D9lYRcfzrFZZLJHX7FnJ8pf+V81+b+iFVd2xzvfgk315vibHc3vTVudYmhqjkBfh9yunfUHOgQL/7R7Q+rjubvTliPiNpyMQ8/nrpwTVeVsBQwlzeKephELRqFoiFo4g1LGojMqnn4dYG+8okies8e/zTzGwpeCATiccQYrA4kEsutTYnyu6DhfwDrAu/D/937b5lLAiYJAEsC5V+YFADwAiYnIJ421g3Q/2P2+H+PghcCgXjk8BqdSLCJ/lJHotUatTlZIZmONvNjsKNtcFEczA4NZ0kmm14cJKMjaYmMkEzm7HB6LDOWGZUkOBhaXBoWlwYHpaHFzOjYCBkdHhpbPDsqLaVH2qzx/4CCFwKBaAgkmuAnxfo1sfg/6ktU7EqMhY8u+NtbbXu4Nc729tJvnrJUu6KlJpI1U/XxH+8LqHd+yV4oeNvrda4uug3XUtBAvzIEQ10lwAqF632mCgY6rFmF6HQi0ApSdBpDNYAmi0xCdEPOW/pdVtUNIS9nNVUo6lKEtr8DtfDFeAs7N0BTsiKRdYdME4uGaoUFjw8RlmQg0YRMdUzbrd6WODswQG/drGJZbHl1OFGHb7GlznfAF72N9u4jbCKZTZITCqKxEtbVZB2W00hIMQ5V4smruBKbFRUWc+oid2764jlH4V8yiCboK+LgyPM+3dy8i+uCKElk+w6z02okr67tILV/lPQHWi5Vue6krf/j+h8CQTXs+h+OfwSiMdGG4x+BaGz7H+oTKvaN2GX4+HcjXfvmlfY4m0zSt1cdSxxJFgVQ8a+RrKEHQwerrHL8sr2zDhH1AmQYJlkq6PU1vqG0q86Cdg5KJmRSd1lZI2uySYDUzy2zF2YlZ9ta2Au99fgDu/3AYpXAAnjGH9q/mU9YfNFWp69PbJn/uCOkP2zJrntjFeoUugDv6eo1bZgTDXmN1OUO8nL4qv/ihkHq8Tg3ZAkyc2R21AqRl1eMYJxU1ESLW8rrQcG2/bUwc/7VBb7fvNyUc3Go/yMQqP/j+EcgGnb80/RHFP0R/SdsjScTt4/ts+bUbxV9c2o9SxSi+48Phcypbcmu59SOarTdMl1Qj4paqSuoumyEqS3+ddmwKbciavaEOUy4psrZ0Ik6rKjCArSlUNS1afZUjsi1ZLEoyereZBUy969V34bT6fSOVT2c/yMQjX7/j1Ffo+h34e0S/a2HS8gd2m8Rcrde992orqmLggROS4KhIyE3K1fm3K7M4I5uQJAw8uYDeQKzpsN2NWHP8gyYZ9i5pmoLAoLm9msd1t6Yt5lgm3jtoR8Ob4s9uW1/qru1NWuIzMWeV0TlUZeWg30x4fdsxdwAU4/3tKUror4SsaVmb274hkFgMqJva6GjkHXYxVNUfJSdY+hDRJ0IRcWQc0EB0TRVE7LuDsG92v+H938EgsL1fwQCgfw/AoHA+z8CgXji7//N1Dcp5texcfoB9Ts4nIa/h4eJwy3swployzFYBiFCTs7LnvmYL+q5za6n4uyZM66Pp5oENRHPhhBoPrHDo+lZtRDKPNWjqiyCB5zUqDfC2ZdqQgi2jGVXIWmA+ambOoLWCaEYrcqnrKoCqTh5qIW9nIlu5OtF2HzobMJ0W9kf98yt5oNxNpOht0Z8zexPURvDhjS0X777zZ677ZMqAncnvG0ovWdmEsjesa9z+sbICpK4sSv+UjN9lemRPepsLQ0kaUuOH2hhLyajO9Olxt2OdMNHcf6PQOD8H4FAIP+HQCDw/o9AIBpl/+8WRX+HFuBj6qFUonT5qOUsalO0mCTNJMDyBAydFN1kharDXQEWqVrqcEhutMvT+Igk18ETydoG8UL9rZ55UZGXgJWJSLKswUNX6plXjR+J4mZce7s8+HTSNoRMMNx5W3zaMof8qu1DKygNho4HmiQo2zWptqTmzH3EsrQzYs31iGVJTHdYfUvggrovxfVBl5i0HtigmyGJZC179D7XVdaiKm2EZ5UjyrKx0m8mSHLn+PnLPD/DZbiJmSmwbx97Pul6Rwv1i+Zm4oiDpw+m087ZqiYvy0p4+Y7Muhizu8zqw1ehKOYqldfVopb1bQEOxFbsDB27SllRIl12ueVWEu7S//q2XLCz+bfSsymr8XH/LwKB838c/whEw45/mvmYghcCgWgcNDUlEglz/t9C36Tom8w7TFfsvdggfY/6AXUSm+f/gBfZKC/b1cSGkKmhOrTjcfbzvXTpgHWGLK0LftfpgqM3+uM+6xAF52em+CtcvTNM6xd/fL+ngSaV5+LseA9daq+U6fO2LTjP+vJF9daUGJLeLNDvtNt7oFjyy8/a5fWGluf4c/dFfSayPCd9dXme0/iU+1ivFJybvHEszo5106XuSuHeo8fcvLyYnpqia1ObJXuxdQteeibOjnTSpXilYPcpam5Gbri7ptDqlGaRlWew+Qs0N5ji/B+BaPD5/38oeCEQiIZBczNM/xP2+P+EghcCgWggMIw9/nH+j0Dg+h8CgcDxj0AgcPwjEAgc/wgEgnpi9//EqTMUk499GJPoP9BXqF9BsB5KB3vi7ItJusRX7BKqNrHYWwyCkadrTBRCTzLtFIIC/4YF3x6HKX5u0rRe4MBhdLJ0+GScncjQpQmfqUSNAxvwxlIbOxBiOhF2pm1AUS3x+9RJuS5fUraDl+TNbmgnMBzpq6qU6V9G8JxRe5GpOnWpOsGriuWpxi7bE7vFl9q4OMtD+eNh5buNbHnh9uI/F1WFwDlVtfD8hqcqvr/ddgEbk6902W3RG1YXq76C6SrJi0xGVcQ7oaoWliDld6ttlV5qPQFNAUZSQ1XF2z7IKxcGjxgJ+CavU4fas7xqOGf6m8N9cIldlYOdcfbl3tqvqvMoRLPFXBMsv6CvTl1CTvMq47gqt3vBt4OoMnjMA7T/QSBw/o9AIHD8IxCIBsJ/AZ/wKBoAuAAA"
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

function Assert-NoSecrets {
    param(
        [string]$Text,
        [string]$Label
    )
    $altPrefix = 'sk-' + 'or-' + 'v1-'
    $secretPattern = "(hub_sk_[0-9a-fA-F]{12,}|Bearer\s+[A-Za-z0-9._\-]{16,}|$altPrefix|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
    Assert-Condition (-not [regex]::IsMatch($Text, $secretPattern)) "Secret-like token detected in $Label"
}

function Resolve-ExpectedHash {
    param(
        [string]$SumsFile,
        [string]$FileName
    )
    $lines = Get-Content -LiteralPath $SumsFile -Encoding UTF8
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ($trimmed -eq "") {
            continue
        }
        $match = [regex]::Match($trimmed, '^([0-9a-fA-F]{64})\s+\*?(.+)$')
        if ($match.Success) {
            $entryName = [System.IO.Path]::GetFileName($match.Groups[2].Value.Trim())
            if ($entryName.Equals($FileName, [System.StringComparison]::OrdinalIgnoreCase)) {
                return $match.Groups[1].Value.ToLowerInvariant()
            }
        }
    }
    throw "SMOKE_FAIL: Hash entry for '$FileName' not found in '$SumsFile'"
}

function Test-Sha256IfProvided {
    param(
        [string]$FilePath,
        [string]$SumsPath
    )
    if ($SumsPath -eq "") {
        Write-Host "[WARN] -ChecksumsPath not provided; skipping SHA-256 verification for $([System.IO.Path]::GetFileName($FilePath))"
        return
    }
    $resolvedSums = (Resolve-Path -LiteralPath $SumsPath).Path
    $fileName = [System.IO.Path]::GetFileName($FilePath)
    $expectedHash = Resolve-ExpectedHash -SumsFile $resolvedSums -FileName $fileName
    $actualHash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-Condition ($actualHash -eq $expectedHash) "SHA-256 mismatch for $fileName (expected $expectedHash, got $actualHash)"
    Write-Host "[OK] SHA-256 verified: $fileName ($actualHash)"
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
        [string]$DbPath
    )
    $output = (& $CliExe doctor --json --db-path $DbPath 2>&1 | Out-String)
    $exitCode = $LASTEXITCODE
    Assert-Condition ($exitCode -in @(0, 1)) "hub.exe doctor --json exited unexpectedly with code $exitCode`n$output"
    Assert-NoSecrets -Text $output -Label "hub.exe doctor --json"
    try {
        $json = $output | ConvertFrom-Json
    }
    catch {
        throw "SMOKE_FAIL: hub.exe doctor --json produced invalid JSON: $($_.Exception.Message)`n$output"
    }
    Assert-Condition ($json.PSObject.Properties.Name -contains "checks") "hub.exe doctor --json missing checks property"
    Assert-Condition ($json.checks -is [System.Array]) "hub.exe doctor --json checks property is not an array"
    Assert-Condition ($json.PSObject.Properties.Name -contains "schema_version") "hub.exe doctor --json missing schema_version property"
    Assert-Condition ($json.schema_version -ge 1) "hub.exe doctor --json invalid schema_version"
    return [pscustomobject]@{
        ExitCode = $exitCode
        Json     = $json
        Raw      = $output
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
    $appExe = Join-Path $StageDir "hubneuro-app.exe"
    $cliExe = Join-Path $StageDir "hub.exe"
    Assert-Condition (Test-Path -LiteralPath $appExe) "[$Label] Missing hubneuro-app.exe in $StageDir"
    Assert-Condition (Test-Path -LiteralPath $cliExe) "[$Label] Missing hub.exe in $StageDir"

    Test-SmartScreenAndDefender -FilePath $appExe -Label "$Label/hubneuro-app.exe"
    Test-SmartScreenAndDefender -FilePath $cliExe -Label "$Label/hub.exe"

    New-Item -ItemType Directory -Force -Path $IsoLocalAppData, $IsoAppData, $IsoUserProfile | Out-Null
    $env:LOCALAPPDATA = $IsoLocalAppData
    $env:APPDATA = $IsoAppData
    $env:USERPROFILE = $IsoUserProfile

    # 1. Verify CLI skills output (UTF-8 Cyrillic).
    $skillsOutput = (& $cliExe skills 2>&1 | Out-String)
    $skillsExit = $LASTEXITCODE
    Assert-Condition ($skillsExit -eq 0) "[$Label] hub.exe skills exited with code $skillsExit"
    Assert-Condition ($skillsOutput -match "Встроенные скиллы") "[$Label] hub.exe skills output missing Russian header"
    Assert-NoSecrets -Text $skillsOutput -Label "$Label/hub.exe skills"
    Write-Host "[OK] [$Label] hub.exe skills passed (exit 0)"

    # 2. Verify CLI doctor --json on an isolated database path.
    $dbDir = Join-Path $IsoAppData "hubneuro"
    New-Item -ItemType Directory -Force -Path $dbDir | Out-Null
    $testDb = Join-Path $dbDir "state.db"
    $doctor = Invoke-DoctorAndParse -CliExe $cliExe -DbPath $testDb
    Write-Host "[OK] [$Label] hub.exe doctor --json passed (exit $($doctor.ExitCode), checks=$($doctor.Json.checks.Count))"

    # 3. Launch GUI from Cyrillic path with spaces.
    $sessionId = (Get-Process -Id $PID).SessionId
    $hasInteractiveDesktop = [Environment]::UserInteractive -and ($sessionId -ne 0)
    $guiProcess = Start-Process -FilePath $appExe -WorkingDirectory $StageDir -PassThru
    try {
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        if ($IsHeadless) {
            Write-Host "[WARN] [$Label] -Headless specified: skipping MainWindowHandle/title verification (startup stability and app.log checks still enforced)"
            Start-Sleep -Seconds $TimeoutSeconds
            $guiProcess.Refresh()
            Assert-Condition (-not $guiProcess.HasExited) "[$Label] hubneuro-app.exe exited prematurely with code $($guiProcess.ExitCode)"
        }
        elseif (-not $hasInteractiveDesktop) {
            Write-Host "[WARN] [$Label] Non-interactive desktop detected (UserInteractive=$([Environment]::UserInteractive), SessionId=$sessionId): MainWindowHandle verification skipped. Pass -Headless explicitly in CI or run interactively on Windows 11."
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

    # 4. Inspect startup diagnostics log (DX11 + OS + no panics/secrets).
    $logPath = Join-Path $IsoLocalAppData "HubNeuro\logs\app.log"
    Assert-Condition (Test-Path -LiteralPath $logPath) "[$Label] Startup log not created at $logPath"
    $logText = Get-Content -LiteralPath $logPath -Raw -Encoding UTF8
    Assert-Condition ($logText -match "startup version=") "[$Label] app.log missing startup version line"
    Assert-Condition ($logText -match "os=windows") "[$Label] app.log missing os=windows"
    Assert-Condition ($logText -match "backend=dx11") "[$Label] app.log missing backend=dx11"
    Assert-Condition ($logText -notmatch "(?i)panicked at") "[$Label] Panic detected in app.log"
    Assert-NoSecrets -Text $logText -Label "$Label/app.log"

    if ($logText -match "gpu_window_initialized") {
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

    $doctorOk = Invoke-DoctorAndParse -CliExe $CliExe -DbPath $validDb
    $sqliteCheck = $doctorOk.Json.checks | Where-Object { $_.id -eq "sqlite" } | Select-Object -First 1
    Assert-Condition ($null -ne $sqliteCheck) "hub.exe doctor --json missing sqlite check after v7->v9 migration"
    Assert-Condition ($sqliteCheck.status -eq "pass") "Expected sqlite status=pass after v7->v9 migration, got '$($sqliteCheck.status)' ($($sqliteCheck.message_ru))"
    Assert-Condition ($sqliteCheck.code -eq "db_ok") "Expected sqlite code=db_ok after v7->v9 migration, got '$($sqliteCheck.code)'"
    Assert-Condition ($sqliteCheck.message_ru -match "v9") "Expected sqlite message_ru to report schema v9, got '$($sqliteCheck.message_ru)'"
    $verAfter = Get-SqliteUserVersion -DbPath $validDb
    Assert-Condition ($verAfter -eq 9) "Expected user_version=9 after migration, got $verAfter"
    Write-Host "[OK] SQLite migration v7 -> v9 verified (user_version $verBefore -> $verAfter, quick_check ok)"

    if ($usingEmbedded) {
        $historyOut = (& $CliExe history --db-path $validDb 2>&1 | Out-String)
        $historyExit = $LASTEXITCODE
        Assert-Condition ($historyExit -eq 0) "hub.exe history failed after v7->v9 migration (exit $historyExit): $historyOut"
        Assert-Condition ($historyOut -match "Лабораторная сессия v7") "Migrated session missing from hub.exe history: $historyOut"

        $receiptsOut = (& $CliExe receipts --db-path $validDb 2>&1 | Out-String)
        $receiptsExit = $LASTEXITCODE
        Assert-Condition ($receiptsExit -eq 0) "hub.exe receipts failed after v7->v9 migration (exit $receiptsExit): $receiptsOut"
        Assert-Condition ($receiptsOut -match "a\.txt") "Migrated checkpoint receipt missing from hub.exe receipts: $receiptsOut"
        Write-Host "[OK] Migrated v9 history and receipts preserved"

        # C. CLI Undo conflict refusal + clean Undo with byte-exact CRLF preservation.
        $wsDir = Join-Path $WorkDir "Проект проверка 2026"
        New-Item -ItemType Directory -Force -Path $wsDir | Out-Null
        $targetFile = Join-Path $wsDir "a.txt"

        [System.IO.File]::WriteAllBytes($targetFile, $ExpectedManualBytes)
        $conflictOut = (& $CliExe undo 1 --workspace $wsDir --db-path $validDb 2>&1 | Out-String)
        $conflictExit = $LASTEXITCODE
        Assert-Condition ($conflictExit -ne 0) "Expected non-zero exit when undoing over manual edit, got 0: $conflictOut"
        Assert-Condition ($conflictOut -match "изменён вручную") "Expected conflict message from hub.exe undo, got: $conflictOut"
        $afterConflictBytes = [System.IO.File]::ReadAllBytes($targetFile)
        Assert-Condition (Test-BytesEqual -Left $afterConflictBytes -Right $ExpectedManualBytes) "Manual edit was overwritten on conflict!"
        Write-Host "[OK] CLI Undo conflict protection verified (disk untouched)"

        [System.IO.File]::WriteAllBytes($targetFile, $ExpectedAfterBytes)
        $undoOut = (& $CliExe undo 1 --workspace $wsDir --db-path $validDb 2>&1 | Out-String)
        $undoExit = $LASTEXITCODE
        Assert-Condition ($undoExit -eq 0) "Expected exit 0 for clean hub.exe undo, got $undoExit`: $undoOut"
        $restoredBytes = [System.IO.File]::ReadAllBytes($targetFile)
        Assert-Condition (Test-BytesEqual -Left $restoredBytes -Right $ExpectedBeforeBytes) "Restored file did not preserve exact CRLF bytes!"
        Write-Host "[OK] CLI Undo clean restore verified (CRLF preserved byte-for-byte)"
    }
    else {
        Write-Host "[INFO] Custom -FixtureV7DbPath supplied: skipping built-in session/receipt/undo fixture assertions"
    }

    # B. Failed v7 -> v9 migration must roll back transactionally to v7 and recover cleanly from .bak.
    $failDb = Join-Path $WorkDir "broken-v7.db"
    $failBackup = "$failDb.v7.bak"
    Expand-GzipBase64ToFile -Base64Text $EmbeddedFailV7GzipBase64 -OutputPath $failDb
    Copy-Item -LiteralPath $failDb -Destination $failBackup -Force
    $origFailHash = (Get-FileHash -LiteralPath $failBackup -Algorithm SHA256).Hash.ToLowerInvariant()
    $failVerBefore = Get-SqliteUserVersion -DbPath $failDb
    Assert-Condition ($failVerBefore -eq 7) "Expected broken v7 fixture user_version=7, got $failVerBefore"

    $doctorFail = Invoke-DoctorAndParse -CliExe $CliExe -DbPath $failDb
    $failSqliteCheck = $doctorFail.Json.checks | Where-Object { $_.id -eq "sqlite" } | Select-Object -First 1
    Assert-Condition ($doctorFail.ExitCode -eq 1) "Expected exit 1 on failed v7->v9 migration, got $($doctorFail.ExitCode)"
    Assert-Condition ($null -ne $failSqliteCheck -and $failSqliteCheck.status -eq "fail") "Expected sqlite status=fail on broken v7 migration"
    $failVerAfter = Get-SqliteUserVersion -DbPath $failDb
    Assert-Condition ($failVerAfter -eq 7) "Broken v7->v9 migration did not roll back user_version (got $failVerAfter)!"

    Copy-Item -LiteralPath $failBackup -Destination $failDb -Force
    $restoredFailHash = (Get-FileHash -LiteralPath $failDb -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-Condition ($restoredFailHash -eq $origFailHash) "Backup recovery hash mismatch ($restoredFailHash != $origFailHash)"
    Write-Host "[OK] Failed v7 -> v9 migration rolled back to v7 and recovered byte-for-byte from .bak"

    # Note: v9 compatibility warning check (older client refuses v9 with UnsupportedSchemaVersion).
    Write-Host "[NOTE] Do NOT open migrated v9 state.db with older clients (< SCHEMA_VERSION 9, including v8); GUI PatchPreview live diff remains a manual checklist step."
    return $validDb
}

Assert-Condition ($ArchivePath -ne "" -or $InstallerPath -ne "" -or $ExtractedDir -ne "") "Pass -ArchivePath, -InstallerPath, and/or -ExtractedDir"

$TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("HubNeuro Тест 2026 " + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
$OrigLocalAppData = $env:LOCALAPPDATA
$OrigAppData = $env:APPDATA
$OrigUserProfile = $env:USERPROFILE
$InstalledUninstaller = ""
$MigrationDbPath = ""

try {
    New-Item -ItemType Directory -Force -Path $TempRoot | Out-Null
    $PrimaryCliExe = ""

    # --- 1. Portable ZIP snapshot ---
    if ($ArchivePath -ne "") {
        $resolvedArchive = (Resolve-Path -LiteralPath $ArchivePath).Path
        Test-Sha256IfProvided -FilePath $resolvedArchive -SumsPath $ChecksumsPath

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($resolvedArchive)
        try {
            $entryNames = @($zip.Entries | ForEach-Object { $_.FullName })
            Assert-Condition ($entryNames.Count -gt 0) "Archive is empty"
            $hasApp = $false
            $hasCli = $false
            foreach ($entry in $entryNames) {
                $lower = $entry.ToLowerInvariant()
                $isAllowed = $lower.EndsWith(".exe") -or $lower.EndsWith(".txt") -or $lower.EndsWith(".md") -or $lower -eq "license"
                Assert-Condition $isAllowed "Unexpected file inside release archive: $entry"
                $leaf = [System.IO.Path]::GetFileName($entry).ToLowerInvariant()
                if ($leaf -eq "hubneuro-app.exe") { $hasApp = $true }
                if ($leaf -eq "hub.exe") { $hasCli = $true }
            }
            Assert-Condition ($hasApp -and $hasCli) "Archive must contain both hubneuro-app.exe and hub.exe"
            Write-Host "[OK] Portable ZIP content clean ($($entryNames.Count) entries)"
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

        $PrimaryCliExe = Join-Path $portableDir "hub.exe"
    }
    elseif ($ExtractedDir -ne "") {
        $resolvedDir = (Resolve-Path -LiteralPath $ExtractedDir).Path
        $portableDir = Join-Path $TempRoot "Программа с пробелами\Extracted"
        New-Item -ItemType Directory -Force -Path $portableDir | Out-Null
        Copy-Item -LiteralPath (Join-Path $resolvedDir "hubneuro-app.exe") -Destination $portableDir -Force
        Copy-Item -LiteralPath (Join-Path $resolvedDir "hub.exe") -Destination $portableDir -Force

        Test-AppRuntimeAndLog `
            -Label "extracted" `
            -StageDir $portableDir `
            -IsoLocalAppData (Join-Path $TempRoot "iso-ext\LocalAppData") `
            -IsoAppData (Join-Path $TempRoot "iso-ext\AppData") `
            -IsoUserProfile (Join-Path $TempRoot "iso-ext\UserProfile") `
            -TimeoutSeconds $LaunchTimeoutSeconds `
            -IsHeadless:$Headless

        $PrimaryCliExe = Join-Path $portableDir "hub.exe"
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
        Test-Sha256IfProvided -FilePath $resolvedInstaller -SumsPath $ChecksumsPath
        Test-SmartScreenAndDefender -FilePath $resolvedInstaller -Label "inno-setup/$([System.IO.Path]::GetFileName($resolvedInstaller))"

        $installDir = Join-Path $TempRoot "Программа с пробелами\Установлено"
        $setupLog = Join-Path $TempRoot "inno-setup.log"
        $setupArgs = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER /DIR=`"$installDir`" /TASKS=`"`" /LOG=`"$setupLog`""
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
            if (-not (Test-Path -LiteralPath (Join-Path $installDir "hubneuro-app.exe")) -and
                -not (Test-Path -LiteralPath (Join-Path $installDir "hub.exe"))) {
                break
            }
            Start-Sleep -Milliseconds 250
        }
        Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $installDir "hubneuro-app.exe"))) "hubneuro-app.exe still present after uninstall"
        Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $installDir "hub.exe"))) "hub.exe still present after uninstall"
        Assert-Condition (Test-Path -LiteralPath $preservedDb) "User SQLite database state.db was deleted by uninstall!"
        $postUninstallHash = (Get-FileHash -LiteralPath $preservedDb -Algorithm SHA256).Hash.ToLowerInvariant()
        Assert-Condition ($postUninstallHash -eq $preUninstallHash) "User SQLite database changed during uninstall!"
        Write-Host "[OK] Inno Setup uninstall removed binaries and preserved state.db"
    }

    Write-Host "WIN11_SMOKE_OK"
    exit 0
}
catch {
    Write-Error $_
    exit 1
}
finally {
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
