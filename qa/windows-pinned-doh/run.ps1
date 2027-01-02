$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows'){throw 'disposable CI runner required'}
$root=Join-Path $env:RUNNER_TEMP ("wintun-doh-"+[guid]::NewGuid().ToString('N'))
$out=Join-Path $env:RUNNER_TEMP 'wintun-doh-results'
New-Item $root,$out -ItemType Directory -Force | Out-Null
$zip=Join-Path $root 'wintun.zip'
Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $zip
if((Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'){throw 'Wintun archive checksum mismatch'}
Expand-Archive $zip -DestinationPath $root
$dll=Join-Path $root 'wintun/bin/amd64/wintun.dll'
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'){throw 'Wintun amd64 checksum mismatch'}
Get-AuthenticodeSignature $dll | Format-List Status,StatusMessage | Out-File (Join-Path $out 'driver-signature.txt')
Copy-Item $dll (Join-Path $root 'wintun.dll')
$exe=Join-Path $root 'native-doh.exe'
$env:GOTOOLCHAIN='local'
$env:VENTO_DISPOSABLE_WINTUN_DOH_QA='1'
Push-Location $PSScriptRoot
try {
  go version | Out-File (Join-Path $out 'go-version.txt')
  go test -count=3 -v peer.go peer_test.go 2>&1 | Tee-Object (Join-Path $out 'peer-local.txt')
  if($LASTEXITCODE -ne 0){throw 'peer TLS test failed'}
  go build -mod=mod -o $exe . 2>&1 | Tee-Object (Join-Path $out 'build.txt')
  if($LASTEXITCODE -ne 0){throw 'native Go build failed'}
  Copy-Item go.mod,go.sum $out
  go version -m $exe | Out-File (Join-Path $out 'build-info.txt')
  Get-FileHash $exe -Algorithm SHA256 | Format-List | Out-File (Join-Path $out 'exe-sha256.txt')
  Push-Location $root
  try {
    for($i=1;$i -le 3;$i++) {
      $result=Join-Path $out "native-$i.txt"
      & $exe 2>&1 | Tee-Object $result
      if($LASTEXITCODE -ne 0){throw "native fixture failed cycle=$i rc=$LASTEXITCODE"}
      $log=Get-Content $result -Raw
      if(([regex]::Matches($log,'(?m)^WINDOWS_PINNED_DOH_PASS exact_tls=2 held=1 route_loss=1 stale_no_socket=1 restored_no_reopen=1 denied_peer_requests=0')).Count -ne 1 -or $log -notmatch 'WINDOWS_PINNED_DOH_CLEANUP_PASS'){throw "missing exact evidence cycle=$i"}
      if(([regex]::Matches($log,'(?m)^EXACT_DOH ')).Count -ne 2 -or ([regex]::Matches($log,'(?m)^CLEAN (route|address|adapter) .* err=<nil>')).Count -ne 6 -or $log -match '(?m)^FAIL '){throw "missing cleanup/request evidence cycle=$i"}
      $left=Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.221.100/32' -ErrorAction SilentlyContinue
      if($left){throw 'fixture route remained'}
    }
  } finally {Pop-Location}
} finally {
  Pop-Location
  Remove-Item Env:VENTO_DISPOSABLE_WINTUN_DOH_QA -ErrorAction SilentlyContinue
  $left=Get-NetAdapter -IncludeHidden | Where-Object {$_.Name -like 'VentoQA-DoH-*'}
  $left | Format-List Name,Status,InterfaceDescription | Out-File (Join-Path $out 'remaining-adapters.txt')
  if($left){throw 'fixture adapter remained'}
}
