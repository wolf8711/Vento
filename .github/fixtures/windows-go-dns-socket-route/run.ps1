$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
$root=Join-Path $env:RUNNER_TEMP ("dns-go-route-"+[guid]::NewGuid().ToString('N'))
$out=Join-Path $env:RUNNER_TEMP 'dns-go-route-results'
New-Item $root,$out -ItemType Directory -Force | Out-Null
$zip=Join-Path $root 'wintun.zip'
Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $zip
if((Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'){throw 'Wintun archive checksum mismatch'}
Expand-Archive $zip -DestinationPath $root
$dll=Join-Path $root 'wintun/bin/amd64/wintun.dll'
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'){throw 'Wintun amd64 checksum mismatch'}
Get-AuthenticodeSignature $dll | Format-List Status,StatusMessage | Out-File (Join-Path $out 'driver-signature.txt')
$source=Join-Path $PSScriptRoot 'fixture.cpp'
$exe=Join-Path $root 'dns-go-route-fixture.exe'
$goExe=Join-Path $root 'dns-go-peer.exe'
$goSrc=Join-Path $PSScriptRoot 'peer.go'
$env:CGO_ENABLED='0'
$env:GOOS='windows'
$env:GOARCH='amd64'
$env:GOPROXY='off'
$inc=Join-Path $root 'wintun/include'
Push-Location $root
try {
  go version | Out-File (Join-Path $out 'go-version.txt')
  & go build -trimpath -o $goExe $goSrc 2>&1 | Tee-Object (Join-Path $out 'go-build.txt')
  if($LASTEXITCODE -ne 0){throw 'Go fixture compile failed'}
  Get-FileHash $goExe -Algorithm SHA256 | Format-List | Out-File (Join-Path $out 'go-sha.txt')
  & cl.exe /nologo /EHsc /std:c++17 /W4 /D_WIN32_WINNT=0x0A00 "/I$inc" $source "/Fe:$exe" 2>&1 | Tee-Object (Join-Path $out 'build.txt')
  if($LASTEXITCODE -ne 0){throw 'compile failed'}
  & $exe $dll $goExe 2>&1 | Tee-Object (Join-Path $out 'results.txt')
  if($LASTEXITCODE -ne 0){throw "native DNS socket route fixture failed rc=$LASTEXITCODE"}
  $log=Get-Content (Join-Path $out 'results.txt') -Raw
  if(([regex]::Matches($log,'(?m)^GO_DNS_PHASE_PASS ')).Count -ne 4 -or ([regex]::Matches($log,'(?m)^DNS_ROUTE_RING_QUERY ')).Count -ne 4 -or ([regex]::Matches($log,'(?m)^GO_DNS_SENT ')).Count -ne 4 -or ([regex]::Matches($log,'(?m)^GO_DNS_EXACT ')).Count -ne 2 -or ([regex]::Matches($log,'(?m)^GO_DNS_DENIED_PASS ')).Count -ne 2 -or ([regex]::Matches($log,'(?m)^GO_DNS_RECEIVE .*pktinfo=true')).Count -ne 3 -or $log -notmatch 'GO_DNS_CANCELLED joined_on_exit=1' -or $log -notmatch 'GO_DNS_WRONG_ID rejected=1' -or $log -notmatch 'WINDOWS_GO_DNS_SOCKET_ROUTE_PASS exact=2 cancelled=1 late=1 wrong_id=1 wrong_adapter=0 old_route_denied=1 no_route_denied=1 packet_count=4 settings_changed=0 fallback=0'){throw 'missing exact Go socket DNS witnesses'}
  if(([regex]::Matches($log,'(?m)^CLEAN address=0')).Count -ne 2){throw 'address cleanup not verified'}
} finally {
  Pop-Location
  Get-NetAdapter -IncludeHidden | Where-Object {$_.Name -like 'VentoDNS-*'} | Format-List Name,Status,InterfaceDescription | Out-File (Join-Path $out 'remaining-adapters.txt')
}

