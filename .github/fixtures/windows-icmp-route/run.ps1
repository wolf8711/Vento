$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
$root=Join-Path $env:RUNNER_TEMP ("icmp-route-"+[guid]::NewGuid().ToString('N'))
$out=Join-Path $env:RUNNER_TEMP 'icmp-route-results'
New-Item $root,$out -ItemType Directory -Force | Out-Null
$zip=Join-Path $root 'wintun.zip'
Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $zip
if((Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'){throw 'Wintun archive checksum mismatch'}
Expand-Archive $zip -DestinationPath $root
$dll=Join-Path $root 'wintun/bin/amd64/wintun.dll'
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'){throw 'Wintun amd64 checksum mismatch'}
Get-AuthenticodeSignature $dll | Format-List Status,StatusMessage | Out-File (Join-Path $out 'driver-signature.txt')
$source=Join-Path $PSScriptRoot 'fixture.cpp'
$exe=Join-Path $root 'icmp-route-fixture.exe'
$inc=Join-Path $root 'wintun/include'
Push-Location $root
try {
  & cl.exe /nologo /EHsc /std:c++17 /W4 /D_WIN32_WINNT=0x0A00 "/I$inc" $source "/Fe:$exe" 2>&1 | Tee-Object (Join-Path $out 'build.txt')
  if($LASTEXITCODE -ne 0){throw 'compile failed'}
  & $exe $dll 2>&1 | Tee-Object (Join-Path $out 'results.txt')
  if($LASTEXITCODE -ne 0){throw "native ICMP route fixture failed rc=$LASTEXITCODE"}
  $log=Get-Content (Join-Path $out 'results.txt') -Raw
  if(([regex]::Matches($log,'(?m)^ICMP_ROUTE_PHASE_PASS ')).Count -ne 4 -or ([regex]::Matches($log,'(?m)^ICMP_RING_REQUEST ')).Count -ne 4 -or ([regex]::Matches($log,'(?m)^ICMP_RING_REPLY ')).Count -ne 3 -or $log -notmatch 'ICMP_OLD_ROUTE_DENIED' -or $log -notmatch 'WINDOWS_ICMP_WINTUN_ROUTE_PASS exact_echo=2 wrong_nonce_rejected=1 no_reply_rejected=1 old_route_denied=1 no_route_denied=1 packet_count=4 tcp_fallback=0'){throw 'missing exact native ICMP witnesses'}
  if(([regex]::Matches($log,'(?m)^CLEAN address=0')).Count -ne 2){throw 'address cleanup not verified'}
} finally {
  Pop-Location
  Get-NetAdapter -IncludeHidden | Where-Object {$_.Name -like 'VentoICMP-*'} | Format-List Name,Status,InterfaceDescription | Out-File (Join-Path $out 'remaining-adapters.txt')
}
