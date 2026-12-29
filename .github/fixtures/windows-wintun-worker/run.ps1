$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
$root=Join-Path $env:RUNNER_TEMP ("wintun-worker-"+[guid]::NewGuid().ToString('N'))
$out=Join-Path $env:RUNNER_TEMP 'wintun-worker-results'
New-Item $root,$out -ItemType Directory -Force | Out-Null
$zip=Join-Path $root 'wintun.zip'
Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $zip
if((Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'){throw 'Wintun archive checksum mismatch'}
Expand-Archive $zip -DestinationPath $root
$dll=Join-Path $root 'wintun/bin/amd64/wintun.dll'
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'){throw 'Wintun amd64 checksum mismatch'}
Get-AuthenticodeSignature $dll | Format-List Status,StatusMessage | Out-File (Join-Path $out 'driver-signature.txt')
Copy-Item $dll (Join-Path $root 'wintun.dll')
$source=Join-Path $PSScriptRoot 'route-fixture.cpp'
$exe=Join-Path $root 'route-controller.exe'
$inc=Join-Path $root 'wintun/include'
Push-Location $root
try {
  & cl.exe /nologo /EHsc /std:c++17 /W4 /D_WIN32_WINNT=0x0A00 "/I$inc" $source "/Fe:$exe" 2>&1 | Tee-Object (Join-Path $out 'build.txt')
  if($LASTEXITCODE -ne 0){throw 'compile failed'}
  Copy-Item $exe (Join-Path $root 'route-a.exe')
  Copy-Item $exe (Join-Path $root 'route-b.exe')
  & $exe $out withdraw 2>&1 | Tee-Object (Join-Path $out 'results.txt')
  $rc=$LASTEXITCODE
  if($rc -ne 0){throw "native fixture failed rc=$rc"}
  $log=Get-Content (Join-Path $out 'results.txt') -Raw
  $expectedDrops=2
  if($log -match 'WORKER_STREAM_POST_WITHDRAW port=\d+ nonce=[0-9a-f]{32} drop=1 closed=[01]'){$expectedDrops++}
  if(([regex]::Matches($log,'(?m)^PASS ')).Count -ne 6 -or ([regex]::Matches($log,'(?m)^WORKER_PROBE_PASS ')).Count -ne 3 -or ([regex]::Matches($log,'(?m)^DROP_OK ')).Count -ne $expectedDrops -or ([regex]::Matches($log,'(?m)^WORKER_STREAM_BASELINE ')).Count -ne 1 -or ([regex]::Matches($log,'(?m)^WORKER_STREAM_POST_WITHDRAW ')).Count -ne 1 -or $log -notmatch 'WORKER_ESTABLISHED_WITHDRAW_PASS' -or $log -notmatch 'WITHDRAW_WORKER_LIVE_PERMIT_REVOKED' -or $log -notmatch 'WITHDRAW_RING_EMPTY' -or $log -notmatch 'HELD_STOP_REFUSED' -or $log -notmatch 'STALE_GENERATION_REFUSED' -or $log -notmatch 'ORDERLY_WORKER_PERMIT_REVOKED' -or $log -notmatch 'CRASH_WORKER_PERMIT_REVOKED' -or $log -notmatch 'PERSISTENT_OFF_CONFIRMED' -or $log -notmatch 'ALL_WORKER_LIFETIME_CHECKS_PASS'){throw 'missing exact test evidence'}
} finally {
  Pop-Location
  # Read-only adapter inventory for evidence; no manipulation outside the fixture.
  Get-NetAdapter -IncludeHidden | Where-Object {$_.Name -like 'VentoQALiveTCP-*'} | Format-List Name,Status,InterfaceDescription | Out-File (Join-Path $out 'remaining-adapters.txt')
}
