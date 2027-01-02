$ErrorActionPreference='Stop'
$root=Join-Path $env:RUNNER_TEMP ("wintun-pin-"+[guid]::NewGuid().ToString('N'))
$out=Join-Path $env:RUNNER_TEMP 'wintun-pinned-results'
New-Item $root,$out -ItemType Directory -Force | Out-Null
$zip=Join-Path $root 'wintun.zip'
Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $zip
if((Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'){throw 'Wintun archive checksum mismatch'}
Expand-Archive $zip -DestinationPath $root
$dll=Join-Path $root 'wintun/bin/amd64/wintun.dll'
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'){throw 'Wintun amd64 checksum mismatch'}
Get-AuthenticodeSignature $dll | Format-List Status,StatusMessage | Out-File (Join-Path $out 'driver-signature.txt')
Copy-Item $dll (Join-Path $root 'wintun.dll')
$source=Join-Path $PSScriptRoot 'native-route.cpp'
$exe=Join-Path $root 'native-route.exe'
$inc=Join-Path $root 'wintun/include'
Push-Location $root
try {
  & cl.exe /nologo /EHsc /std:c++17 /W4 /D_WIN32_WINNT=0x0A00 "/I$inc" $source "/Fe:$exe" 2>&1 | Tee-Object (Join-Path $out 'build.txt')
  if($LASTEXITCODE -ne 0){throw 'compile failed'}
  & $exe 2>&1 | Tee-Object (Join-Path $out 'results.txt')
  if($LASTEXITCODE -ne 0){throw "native fixture failed rc=$LASTEXITCODE"}
  $log=Get-Content (Join-Path $out 'results.txt') -Raw
  if(([regex]::Matches($log,'(?m)^WINDOWS_PINNED_ROUTE_PASS exact_echo=2 lost_closed=1 stale_no_socket=1 restored_no_reopen=1 denied_packets=0')).Count -ne 3){throw 'missing exact route evidence'}
  if(([regex]::Matches($log,'(?m)^PACKET ')).Count -ne 6 -or ([regex]::Matches($log,'(?m)^CLEAN address=0')).Count -ne 6 -or ([regex]::Matches($log,'(?m)^CLEAN route=0')).Count -ne 6 -or $log -notmatch 'WINDOWS_PINNED_ROUTE_CLEANUP_PASS'){throw 'packet/cleanup evidence missing'}
  if($log -match '(?m)^FAIL '){throw 'unexpected failures'}
} finally {
  Pop-Location
  Get-NetAdapter -IncludeHidden | Where-Object {$_.Name -like 'VentoQA-Pin*'} | Format-List Name,Status,InterfaceDescription | Out-File (Join-Path $out 'remaining-adapters.txt')
}
