Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Failures = 0
$script:RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
if ([string]::IsNullOrWhiteSpace($script:RepoRoot)) { $script:RepoRoot = (Get-Location).Path }

function Write-Check {
  param([string]$n,[bool]$ok,[string]$d='')
  if ($ok) { Write-Host "PASS: $n"; return }
  $script:Failures++
  if ($d) { Write-Host "FAIL: $n - $d" } else { Write-Host "FAIL: $n" }
}
function Get-RepoText {
  param([string]$p)
  $f=Join-Path $script:RepoRoot $p
  if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { return $null }
  [System.IO.File]::ReadAllText($f,[System.Text.Encoding]::UTF8)
}
function Get-UnpinnedUses {
  param([string]$Yaml)
  $bad=@(); $n=0
  foreach ($line in ($Yaml -split "`r?`n")) {
    $n++; $c=($line -replace '#.*$','').Trim()
    if ($c -match '^-?\s*uses:\s*(\S+)') {
      $v=$Matches[1].Trim()
      if ($v -notmatch '^\./' -and $v -notmatch '@[0-9a-fA-F]{40}$') { $bad+="line $n ($v)" }
    }
  }
  return ,$bad
}
function Get-Jobs {
  param([string]$Yaml)
  $j=@{}
  $m=[regex]::Match($Yaml,'(?ms)^jobs:\s*\r?\n(.*?)(?=^[^\s#]|\z)')
  if (-not $m.Success) { return $j }
  $b=$m.Groups[1].Value
  $ms=[regex]::Matches($b,'(?m)^  ([A-Za-z0-9_-]+):\s*(?:#.*)?\r?\n')
  for ($i=0; $i -lt $ms.Count; $i++) {
    $s=$ms[$i].Index
    if ($i+1 -lt $ms.Count) { $e=$ms[$i+1].Index } else { $e=$b.Length }
    $j[$ms[$i].Groups[1].Value]=$b.Substring($s,$e-$s)
  }
  return $j
}
function Get-JobNeeds {
  param([string]$Block)
  $r=@(); $clean=$Block -replace '(?m)#.*$',''
  $m=[regex]::Match($clean,'(?ms)^    needs:\s*(.*?)(?=^    \S|\z)')
  if ($m.Success) {
    $v=$m.Groups[1].Value -replace '[\[\],]',' '
    foreach ($x in [regex]::Matches($v,'[A-Za-z0-9_-]+')) { $r+=$x.Value }
  }
  return ,$r
}
function Test-DependsOn {
  param([hashtable]$Jobs,[string]$From,[string]$Target)
  if (-not $Jobs.ContainsKey($From)) { return $false }
  $seen=@{}; $st=New-Object System.Collections.Generic.Stack[string]
  foreach ($n in (Get-JobNeeds ($Jobs[$From]))) { $st.Push($n) }
  while ($st.Count -gt 0) {
    $n=$st.Pop(); if ($seen.ContainsKey($n)) { continue }; $seen[$n]=$true
    if ($n -eq $Target) { return $true }
    if ($Jobs.ContainsKey($n)) { foreach ($x in (Get-JobNeeds ($Jobs[$n]))) { $st.Push($x) } }
  }
  return $false
}
function Test-ReleaseRef {
  param([string]$EventName,[string]$Ref,[string]$Version)
  ($EventName -ceq 'push') -and ($Version -match '^[0-9]+\.[0-9]+\.[0-9]+$') -and ($Ref -ceq ('refs/tags/v'+$Version))
}

$cargo=Get-RepoText 'Cargo.toml'; $version=$null
if ($null -ne $cargo) {
  $ws=[regex]::Match($cargo,'(?ms)^\[workspace\.package\]\s*(.*?)(?=^\[|\z)')
  if ($ws.Success) {
    $vm=[regex]::Match($ws.Groups[1].Value,'(?m)^\s*version\s*=\s*"([^"]+)"\s*(?:#.*)?$')
    if ($vm.Success) { $version=$vm.Groups[1].Value }
  }
}
$vok=($null -ne $version) -and ($version -match '^[0-9]+\.[0-9]+\.[0-9]+$')
Write-Check 'Cargo.toml workspace version is strict X.Y.Z' $vok

$iss=Get-RepoText 'packaging/windows/hubneuro-desktop.iss'; if ($null -eq $iss) { $iss='' }
$mok=($iss -match '(?im)^\s*VersionInfoProductName=\{#[A-Za-z0-9_]+\}\s*$') -and
 ($iss -match '(?im)^\s*VersionInfoVersion=\{#[A-Za-z0-9_]+\}\.0\s*$') -and
 ($iss -match '(?im)^\s*VersionInfoProductVersion=\{#[A-Za-z0-9_]+\}\s*$') -and
 ($iss -match '(?im)^\s*VersionInfoCompany=\{#[A-Za-z0-9_]+\}\s*$') -and
 ($iss -match '(?im)^\s*VersionInfoDescription=\{#[A-Za-z0-9_]+\} Installer\s*$')
Write-Check 'ISS has strict VersionInfo metadata' $mok
Write-Check 'ISS has PrivilegesRequired=lowest' ($iss -match '(?im)^\s*PrivilegesRequired\s*=\s*lowest\s*$')
Write-Check 'ISS has no PrivilegesRequiredOverrides dialog' (-not ($iss -match '(?im)^\s*PrivilegesRequiredOverridesAllowed\s*=\s*dialog\s*$'))
$files=[regex]::Match($iss,'(?ms)^\[Files\]\s*(.*?)(?=^\[|\z)').Groups[1].Value
$code=[regex]::Match($iss,'(?ms)^\[Code\]\s*(.*?)(?=^\[|\z)').Groups[1].Value
$lic=($files -match '(?im)^\s*Source:\s*"\.\.\\\.\.\\LICENSE"') -and ($files -match '(?im)^\s*Source:\s*"\.\.\\\.\.\\THIRD_PARTY_NOTICES"')
Write-Check 'ISS installs LICENSE and THIRD_PARTY_NOTICES in [Files]' $lic
Write-Check 'ISS [Code] uses RegValueExists and PathAddedEntry' (($code -match 'RegValueExists') -and ($code -match 'PathAddedEntry'))

function Get-PeNodes {
  param([string]$Text)
  $x=New-Object System.Xml.XmlDocument; $x.LoadXml($Text)
  @($x.SelectNodes("//*[local-name()='pe-file']"))
}
$pNodes=@(); $pValid=$false
$pt=Get-RepoText 'docs/signpath/artifact-configuration-portable.xml'
if ($null -ne $pt) { try { $pNodes=@(Get-PeNodes $pt); $pValid=$true } catch {} }
Write-Check 'Portable SignPath XML is valid' $pValid
$pp=@($pNodes | ForEach-Object { $_.GetAttribute('path') })
Write-Check 'Portable XML has single HubNeuro.exe PE' (($pNodes.Count -eq 1) -and ($pp -contains 'HubNeuro.exe'))

$cNodes=@(); $cValid=$false
$ct=Get-RepoText 'docs/signpath/artifact-configuration-cli.xml'
if ($null -ne $ct) { try { $cNodes=@(Get-PeNodes $ct); $cValid=$true } catch {} }
Write-Check 'CLI SignPath XML is valid' $cValid
$cp=@($cNodes | ForEach-Object { $_.GetAttribute('path') })
Write-Check 'CLI XML has single hub.exe PE' (($cNodes.Count -eq 1) -and ($cp -contains 'hub.exe'))

$installDelete=[regex]::Match($iss,'(?ms)^\[InstallDelete\]\s*(.*?)(?=^\[|\z)').Groups[1].Value
Write-Check 'ISS installs hub.exe conditionally, removes legacy exe, and guards hub.exe cleanup via SHA-256 ownership markers' (
  ($files -match '(?im)^\s*Source:\s*"\{#SourceDir\}\\\{#CliExeName\}".*Tasks:\s*installcli') -and
  ($installDelete -match '(?im)^\s*Type:\s*files;\s*Name:\s*"\{app\}\\\{#LegacyAppExeName\}"') -and
  (-not ($installDelete -match '(?im)\{#CliExeName\}')) -and
  ($code -match 'CliInstalledSha256') -and
  ($code -match 'GetSHA256OfFile') -and
  ($code -match 'RecordOwnedCli') -and
  ($code -match 'TryRemoveOwnedCli') -and
  ($code -match 'ClearCliMarkers')
)

$iNodes=@(); $iValid=$false
$it=Get-RepoText 'docs/signpath/artifact-configuration-installer.xml'
if ($null -ne $it) { try { $iNodes=@(Get-PeNodes $it); $iValid=$true } catch {} }
Write-Check 'Installer SignPath XML is valid' $iValid
$iok=$false; $idet="count=$($iNodes.Count)"
if ($iNodes.Count -eq 1) {
  $ip=$iNodes[0].GetAttribute('path'); $ipn=$iNodes[0].GetAttribute('product-name'); $ipv=$iNodes[0].GetAttribute('product-version')
  $iok=$ip.Contains('${version}') -and ($ipn -ceq 'HubNeuro Desktop') -and $ipv.Contains('${version}')
  $idet=$ip
}
Write-Check 'Installer XML has one versioned HubNeuro Desktop PE' $iok $idet

$tpl=Get-RepoText 'docs/signpath/release-signpath.yml.template'; $build=Get-RepoText '.github/workflows/build.yml'
$tt=if ($null -ne $tpl) { $tpl } else { '' }; $bt=if ($null -ne $build) { $build } else { '' }
$bad=Get-UnpinnedUses $tt
Write-Check 'Release template actions are pinned to 40-char SHAs' (($null -ne $tpl) -and ($bad.Count -eq 0)) ($bad -join '; ')
Write-Check 'Template sets persist-credentials: false' (($null -ne $tpl) -and ($tt -match '(?im)^\s*persist-credentials:\s*false\s*$'))
Write-Check 'build.yml sets persist-credentials: false' (($null -ne $build) -and ($bt -match '(?im)^\s*persist-credentials:\s*false\s*$'))
$jobs=Get-Jobs $tt
$hj=$jobs.ContainsKey('validate-ref') -and $jobs.ContainsKey('sign-bin') -and $jobs.ContainsKey('sign-installer')
Write-Check 'Template separates validate-ref/sign-bin/sign-installer jobs' $hj
$sb=if ($hj) { $jobs['sign-bin'] } else { '' }
$wb=if ($jobs.ContainsKey('windows-build')) { $jobs['windows-build'] } else { '' }
Write-Check 'Template splits portable GUI and CLI SignPath artifacts and policies' (
  ($wb -match 'name:\s*unsigned-windows-x64-gui') -and
  ($wb -match 'name:\s*unsigned-windows-x64-cli') -and
  ($sb -match 'release-signing-portable') -and
  ($sb -match 'release-signing-cli') -and
  ($sb -match 'unsigned_gui_artifact_id') -and
  ($sb -match 'unsigned_cli_artifact_id')
)
Write-Check 'sign-bin and sign-installer depend on validate-ref' ($hj -and (Test-DependsOn $jobs 'sign-bin' 'validate-ref') -and (Test-DependsOn $jobs 'sign-installer' 'validate-ref'))
$vr=''; if ($hj) { $vr=$jobs['validate-ref'] }
Write-Check 'validate-ref checks push, exact tag version and Cargo.toml' (($vr -match 'github\.event_name|GITHUB_EVENT_NAME') -and ($vr -match 'github\.ref|GITHUB_REF') -and ($vr -match 'refs/tags/v') -and ($vr -match 'push') -and ($vr -match 'Cargo\.toml|workspace\.package'))
$sk=@(); foreach ($k in @($jobs.Keys)) { if ($jobs[$k] -match 'release-signing') { $sk+=$k } }
$sok=($sk.Count -gt 0); $sdet="count=$($sk.Count)"
foreach ($k in $sk) {
  if (-not (Test-DependsOn $jobs $k 'validate-ref')) { $sok=$false; $sdet+="; $k lacks validate-ref" }
  if ($jobs[$k] -match 'workflow_dispatch') { $sok=$false; $sdet+="; $k mentions workflow_dispatch" }
}
Write-Check 'release-signing jobs gated by validate-ref, not workflow_dispatch' $sok $sdet
$vt=if ($null -ne $version -and $version -match '^[0-9]+\.[0-9]+\.[0-9]+$') { $version } else { '0.0.0' }
$wr=if ($vt -eq '9.9.9') { '9.9.8' } else { '9.9.9' }
$cases=@(@{e='push';r='refs/heads/main';w=$false},@{e='push';r="refs/tags/v$vt-dirty";w=$false},@{e='push';r="refs/tags/v$wr";w=$false},@{e='workflow_dispatch';r="refs/tags/v$vt";w=$false},@{e='push';r="refs/tags/v$vt";w=$true})
$br=@(); foreach ($c in $cases) { if ((Test-ReleaseRef $c['e'] $c['r'] $vt) -ne $c['w']) { $br+="$($c['e']) $($c['r'])" } }
Write-Check 'Negative refs and manual dispatch rejected' ($br.Count -eq 0) ($br -join '; ')
if ($script:Failures -gt 0) { Write-Host ("RESULT: FAIL ({0} check(s) failed)" -f $script:Failures); exit 1 }
Write-Host 'RESULT: PASS'; exit 0
