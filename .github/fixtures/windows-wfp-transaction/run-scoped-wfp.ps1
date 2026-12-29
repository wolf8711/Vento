$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = Join-Path $env:RUNNER_TEMP ("wfp-txn-" + [guid]::NewGuid().ToString('N'))
New-Item $root -ItemType Directory | Out-Null
$out = Join-Path $env:RUNNER_TEMP 'wfp-transaction-results'
New-Item $out -ItemType Directory -Force | Out-Null
$exe=Join-Path $root 'scope-owner.exe'
$A=Join-Path $root 'scope-a.exe'; $B=Join-Path $root 'scope-b.exe'
$procs=[System.Collections.Generic.List[System.Diagnostics.Process]]::new()
$keys=@(1..4 | ForEach-Object {[guid]::NewGuid().ToString()})
$positive=0; $blocked=0
$expect=[System.Collections.Generic.List[object]]::new()
$denied=[System.Collections.Generic.List[object]]::new()
$ports=@(); $servers=@()
function Log([string]$line){Write-Host $line; Add-Content (Join-Path $out 'results.txt') $line}
function Assert([bool]$ok,[string]$msg){if(!$ok){throw $msg}}
function StartFixture([string]$tag,[string[]]$argsList){
  $p=Start-Process -FilePath $exe -ArgumentList $argsList -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $out "$tag.out") -RedirectStandardError (Join-Path $out "$tag.err")
  $procs.Add($p); return $p
}
function WaitReady($proc,[string]$file){
  $deadline=[DateTime]::UtcNow.AddSeconds(15)
  do {
    if($proc.HasExited){throw "fixture exited $($proc.ExitCode)"}
    if(Test-Path $file){$v=([string](Get-Content $file -Raw)).Trim();if($v -match '^\d+$'){return [int]$v}}
    Start-Sleep -Milliseconds 100
  } while([DateTime]::UtcNow -lt $deadline)
  throw "fixture ready timeout"
}
function KillFixture($p){
  Assert (!$p.HasExited) 'owner exited unexpectedly'
  Stop-Process -Id $p.Id -Force
  Assert ($p.WaitForExit(10000)) 'owner termination timeout'
}
function InvokeFixtureCommand([string[]]$arguments,[int]$expected,[string]$phase){
  $output=& $exe @arguments 2>&1
  $code=$LASTEXITCODE
  Log "$phase code=$code $output"
  Assert ($code -eq $expected) "$phase expected $expected got $code $output"
}
function SocketCheck([string]$app,[int]$port,[int]$want,[string]$phase){
  $nonce=[guid]::NewGuid().ToString('N')
  $output=& $app client $port $nonce 4 tcp 2>&1
  $rc=$LASTEXITCODE
  Assert ($rc -eq $want) "$phase expected $want got $rc $output"
  $row=[pscustomobject]@{Port=$port;Nonce=$nonce}
  if($want -eq 0){
    Assert ("$output" -match 'ECHO_OK') "$phase missing positive echo"
    $expect.Add($row)
  }else{
    Assert ("$output" -match 'WFP_BLOCKED') "$phase missing WSAEACCES"
    $denied.Add($row)
  }
  Log "$phase port=$port code=$rc nonce=$nonce"
}
function Both([int]$expectedA,[string]$phase){
  foreach($port in $ports){
    SocketCheck $A $port $expectedA "$phase A"
    SocketCheck $B $port 0 "$phase B"
  }
}
try {
  $src=Join-Path $PSScriptRoot 'scoped-wfp.cpp'
  & cl.exe /nologo /EHsc /std:c++17 /W4 /O2 "/Fe:$exe" "/Fo:$root\scoped-wfp.obj" $src /link ws2_32.lib fwpuclnt.lib rpcrt4.lib
  Assert ($LASTEXITCODE -eq 0) 'compile failed'
  Copy-Item $exe $A;Copy-Item $exe $B
  foreach($i in 0..1){
    $ready=Join-Path $root "server-$i.port"
    $server=StartFixture "server-$i" @('server',('"{0}"' -f $ready),'4','tcp')
    $servers+= $server
    $ports+= (WaitReady $server $ready)
  }
  Assert ($ports[0] -ne $ports[1]) 'duplicate ports'
  $scope=@($keys[0],$keys[1],$keys[2],$keys[3],"$($ports[0])","$($ports[1])")
  InvokeFixtureCommand (@('verify')+$scope+@('absent')) 0 'initial owned bundle absent'
  Both 0 'baseline'
  InvokeFixtureCommand (@('txn')+$scope+@('abort','unused')) 0 'explicit transaction abort'
  InvokeFixtureCommand (@('verify')+$scope+@('absent')) 0 'abort removed provider+sublayer+pair'
  Both 0 'after abort'
  $ready=Join-Path $root 'before.ready'
  $owner=StartFixture 'crash-before' (@('txn')+$scope+@('crash-before',('"{0}"' -f $ready)))
  Assert ((WaitReady $owner $ready) -eq 1) 'before ready'
  KillFixture $owner
  InvokeFixtureCommand (@('verify')+$scope+@('absent')) 0 'uncommitted owner killed; entire transaction gone'
  Both 0 'after crash-before'
  $ready=Join-Path $root 'committed.ready'
  $owner=StartFixture 'committed' (@('txn')+$scope+@('commit',('"{0}"' -f $ready)))
  Assert ((WaitReady $owner $ready) -eq 1) 'committed ready'
  InvokeFixtureCommand (@('verify')+$scope+@('present')) 0 'all exact WFP owned objects committed together'
  Both 2 'committed live'
  KillFixture $owner
  InvokeFixtureCommand (@('verify')+$scope+@('present')) 0 'restarted process recovered exact bundle after crash'
  Both 2 'committed owner killed'
  $wrongPort=if($ports[0] -lt 65535 -and $ports[0]+1 -ne $ports[1]){$ports[0]+1}else{$ports[0]-1}
  Assert ($wrongPort -ge 1024 -and $wrongPort -ne $ports[0] -and $wrongPort -ne $ports[1]) 'bad negative control port'
  $wrong=@($keys[0],$keys[1],$keys[2],$keys[3],"$wrongPort","$($ports[1])")
  InvokeFixtureCommand (@('off')+$wrong) 3 'wrong scope OFF rejected'
  InvokeFixtureCommand (@('verify')+$scope+@('present')) 0 'wrong scope did not delete any object'
  Both 2 'after rejected OFF'
  # Exact deletions are staged, but not committed. New traffic must still
  # observe the old persistent rules while the writer is alive and after a crash.
  $ready=Join-Path $root 'off-crash.ready'
  $owner=StartFixture 'off-crash' (@('off-crash')+$scope+@(('"{0}"' -f $ready)))
  Assert ((WaitReady $owner $ready) -eq 1) 'OFF crash stage ready'
  Both 2 'while exact OFF staged'
  KillFixture $owner
  InvokeFixtureCommand (@('verify')+$scope+@('present')) 0 'OFF crash rollback preserved full bundle'
  Both 2 'after OFF crash'
  InvokeFixtureCommand (@('off-abort')+$scope) 0 'explicit OFF abort'
  InvokeFixtureCommand (@('verify')+$scope+@('present')) 0 'OFF abort preserved full bundle'
  Both 2 'after OFF abort'
  # Native dependency refusal must roll back staged own filter deletions.
  $ready=Join-Path $root 'hidden-dependency.ready'
  $sibling=[guid]::NewGuid().ToString()
  $dependency=StartFixture 'hidden-dependency' (@('dependency')+$scope+@($sibling,('"{0}"' -f $ready)))
  Assert ((WaitReady $dependency $ready) -eq 1) 'hidden dependency ready'
  $offArguments=@('off')+$scope
  $output=& $exe @offArguments 2>&1
  $code=$LASTEXITCODE
  Assert ($code -eq 3 -and "$output" -match 'error=0x8032000a') "hidden dependency should block OFF: $code $output"
  Log "PERSISTENT_OFF_DEPENDENCY_REFUSED code=$code $output"
  InvokeFixtureCommand (@('verify')+$scope+@('present')) 0 'hidden dependency rollback preserved full bundle'
  Both 2 'after hidden dependency refused OFF'
  $output=& $exe @offArguments 2>&1
  $code=$LASTEXITCODE
  Assert ($code -eq 3 -and "$output" -match 'error=0x8032000a') "hidden dependency not preserved: $code $output"
  Log "PERSISTENT_HIDDEN_DEPENDENCY_PRESERVED code=$code $output"
  KillFixture $dependency
  InvokeFixtureCommand (@('verify')+$scope+@('present')) 0 'dependency owner killed; own rules remain'
  InvokeFixtureCommand (@('off')+$scope) 0 'explicit correct scope OFF transaction'
  InvokeFixtureCommand (@('verify')+$scope+@('absent')) 0 'all owned objects removed'
  Both 0 'after OFF'
  InvokeFixtureCommand (@('off')+$scope) 0 'idempotent OFF'
  InvokeFixtureCommand (@('verify')+$scope+@('absent')) 0 'idempotent OFF absent'
  foreach($i in 0..1){
    $port=$ports[$i]
    $log=Get-Content (Join-Path $out "server-$i.out")
    $pass=@($expect | Where-Object Port -eq $port)
    $fail=@($denied | Where-Object Port -eq $port)
    foreach($row in $pass){Assert (@($log|Where-Object {$_ -eq "ECHO $($row.Nonce)"}).Count -eq 1) 'positive nonce missing or duplicate'}
    foreach($row in $fail){Assert (@($log|Where-Object {$_ -eq "ECHO $($row.Nonce)"}).Count -eq 0) 'denied nonce reached peer'}
    Assert (@($log | Where-Object {$_ -match '^ECHO '}).Count -eq $pass.Count) 'unexpected peer echo'
  }
  Assert ($expect.Count -eq 30 -and $denied.Count -eq 14) "incorrect expected matrix counts: $($expect.Count)/$($denied.Count)"
  Log "WFP_TRANSACTION_PASS positive=$($expect.Count) blocked=$($denied.Count)"
} finally {
  foreach($p in $procs){if(!$p.HasExited){Stop-Process -Id $p.Id -Force; $null=$p.WaitForExit(10000)}}
  if((Test-Path $exe) -and $ports.Count -eq 2){
    $scope=@($keys[0],$keys[1],$keys[2],$keys[3],"$($ports[0])","$($ports[1])")
    InvokeFixtureCommand (@('off')+$scope) 0 'finally exact cleanup'
    InvokeFixtureCommand (@('verify')+$scope+@('absent')) 0 'finally verified provider+sublayer+pair absent'
  }
}
exit 0
