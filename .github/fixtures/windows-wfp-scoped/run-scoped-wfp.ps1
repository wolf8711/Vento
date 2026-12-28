$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
# Unique runner-local directory; build source is the standalone generic fixture.
$root = Join-Path $env:RUNNER_TEMP ("wfp-scoped-" + [guid]::NewGuid().ToString('N'))
New-Item $root -ItemType Directory | Out-Null
$out = Join-Path $env:RUNNER_TEMP 'wfp-scoped-results'
New-Item $out -ItemType Directory -Force | Out-Null
$src = Join-Path $PSScriptRoot 'scoped-wfp.cpp'
$exe = Join-Path $root 'scope-owner.exe'
$A = Join-Path $root 'scope-a.exe'
$B = Join-Path $root 'scope-b.exe'
$keys = @([guid]::NewGuid().ToString(),[guid]::NewGuid().ToString())
$processes = [System.Collections.Generic.List[System.Diagnostics.Process]]::new()
$expectedEcho = [System.Collections.Generic.List[string]]::new()
$blockedEcho = [System.Collections.Generic.List[string]]::new()
function Log([string]$line) { Write-Host $line; Add-Content (Join-Path $out 'results.txt') $line }
function Assert([bool]$ok,[string]$message) { if (!$ok) { throw $message } }
function Run([string]$file,[string[]]$argsList,[string]$tag) {
  $p = Start-Process -FilePath $file -ArgumentList $argsList -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $out "$tag.out") -RedirectStandardError (Join-Path $out "$tag.err")
  $processes.Add($p)
  return $p
}
function WaitReady($proc,[string]$file) {
  $deadline = [DateTime]::UtcNow.AddSeconds(15)
  do {
    if ($proc.HasExited) { throw "fixture process exited $($proc.ExitCode)" }
    if (Test-Path $file) {
      $v = ([string](Get-Content $file -Raw)).Trim()
      if ($v -match '^\d+$') { return [uint64]$v }
    }
    Start-Sleep -Milliseconds 100
  } while ([DateTime]::UtcNow -lt $deadline)
  throw "fixture ready timeout"
}
function KillOwner($p) {
  Assert (!$p.HasExited) 'owner exited before crash test'
  Stop-Process -Id $p.Id -Force
  Assert ($p.WaitForExit(10000)) 'owner termination timeout'
}
function FilterState([string]$key,[int]$expected) {
  $deadline = [DateTime]::UtcNow.AddSeconds(10)
  do {
    $msg = & $exe query $key 2>&1
    $code = $LASTEXITCODE
    if ($code -eq $expected) { return }
    if ($code -notin @(0,1)) { throw "WFP query failed $code $msg" }
    Start-Sleep -Milliseconds 150
  } while ([DateTime]::UtcNow -lt $deadline)
  throw "filter state expected $expected got $code"
}
function Client([string]$client,[int]$port,[int]$expected,[string]$phase) {
  $nonce = [guid]::NewGuid().ToString('N')
  $msg = & $client client $port $nonce 2>&1
  $code = $LASTEXITCODE
  Assert ($code -eq $expected) "$phase expected $expected got $code $msg"
  if ($expected -eq 0) {
    Assert ("$msg" -match 'ECHO_OK') "$phase missing echo"
    $expectedEcho.Add($nonce)
  } else {
    Assert ("$msg" -match 'WFP_BLOCKED') "$phase missing WFP-specific WSAEACCES"
    $blockedEcho.Add($nonce)
  }
  Log "$phase code=$code nonce=$nonce"
}
try {
  & cl.exe /nologo /EHsc /std:c++17 /W4 /O2 "/Fe:$exe" "/Fo:$root\scoped-wfp.obj" $src /link ws2_32.lib fwpuclnt.lib rpcrt4.lib
  Assert ($LASTEXITCODE -eq 0) 'compile failed'
  Copy-Item $exe $A; Copy-Item $exe $B
  $serverReady = Join-Path $root 'server.port'
  $server = Run $exe @('server',('"{0}"' -f $serverReady)) 'server'
  $port = [int](WaitReady $server $serverReady)
  Assert ($port -ge 1024 -and $port -le 65535) 'invalid loopback port'
  Client $A $port 0 'baseline A'; Client $B $port 0 'baseline B'
  for ($i=0; $i -lt 2; $i++) {
    $mode = @('dynamic','persistent')[$i]
    $key = $keys[$i]
    FilterState $key 1
    $ready = Join-Path $root "$mode.ready"
    $owner = Run $exe @('owner',$key,"$port",$mode,('"{0}"' -f $ready)) $mode
    $id = WaitReady $owner $ready
    FilterState $key 0
    Log "$mode filterId=$id"
    Client $A $port 2 "$mode live A"
    Client $B $port 0 "$mode live B"
    KillOwner $owner
    if ($mode -eq 'dynamic') {
      FilterState $key 1
      Client $A $port 0 'dynamic owner killed A'
      Client $B $port 0 'dynamic owner killed B'
    } else {
      FilterState $key 0
      Client $A $port 2 'persistent owner killed A'
      Client $B $port 0 'persistent owner killed B'
      & $exe cleanup $key
      Assert ($LASTEXITCODE -eq 0) 'explicit persistent filter removal failed'
      FilterState $key 1
      Client $A $port 0 'persistent removed A'
      Client $B $port 0 'persistent removed B'
    }
  }
  $echo = Get-Content (Join-Path $out 'server.out')
  foreach ($n in $expectedEcho) { Assert (@($echo | Where-Object {$_ -eq "ECHO $n"}).Count -eq 1) "missing/duplicate host echo $n" }
  foreach ($n in $blockedEcho) { Assert (@($echo | Where-Object {$_ -eq "ECHO $n"}).Count -eq 0) "blocked nonce reached echo peer $n" }
  Assert (@($echo | Where-Object {$_ -match '^ECHO '}).Count -eq $expectedEcho.Count) 'unexpected peer connections'
  Log "SCOPED_WFP_PASS positive=$($expectedEcho.Count) blocked=$($blockedEcho.Count)"
} finally {
  # Only terminate this script's own processes and remove its exact GUIDs.
  foreach ($p in $processes) { if (!$p.HasExited) { Stop-Process -Id $p.Id -Force; $null = $p.WaitForExit(10000) } }
  if (Test-Path $exe) {
    foreach ($key in $keys) {
      & $exe cleanup $key
      $rc=$LASTEXITCODE
      if ($rc -notin @(0,1)) { throw "exact cleanup error $rc" }
      FilterState $key 1
      Log "CLEANUP verified $key"
    }
  }
}
# The final query intentionally returns 1 (not found). Do not propagate that
# expected native status to the CI shell after every assertion and cleanup passed.
exit 0
