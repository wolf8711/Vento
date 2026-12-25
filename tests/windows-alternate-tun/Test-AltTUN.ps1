param([switch]$Fixture, [int]$FixturePort=18445, [string]$Cacert='')
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
$log=Join-Path $root 'alt-tun-result.txt'
function Say([string]$line) { Write-Host $line; Add-Content -LiteralPath $log -Value $line -Encoding utf8 }
Set-Content -LiteralPath $log -Value 'Vento alternate TCP/TUN diagnostic (scoped route only)' -Encoding utf8
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Say 'FAIL ADMIN_REQUIRED'; exit 1 }
$target='172.66.147.243'; $hostname='example.com'; $port=443; $expectedMin=1
if ($Fixture) { $target='198.18.47.2'; $hostname='vento.test'; $port=18443; $expectedMin=294912; $proxyPort=$FixturePort }
else {
  $settings=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
  if ($settings.ProxyEnable -ne 1 -or $settings.ProxyServer -notmatch '^127\.0\.0\.1:(\d{1,5})$') { Say 'FAIL START_VENTO_SYSTEM_PROXY_FIRST'; exit 1 }
  $proxyPort=[int]$Matches[1]
  $listener=Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort $proxyPort -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
  if (!$listener) { Say 'FAIL LOCAL_PROXY_NOT_LISTENING'; exit 1 }
  $owner=Get-Process -Id $listener.OwningProcess -ErrorAction SilentlyContinue
  if (!$owner -or $owner.ProcessName -notmatch '^Vento') { Say 'FAIL LOCAL_PROXY_NOT_VENTO'; exit 1 }
}
if ($proxyPort -lt 1 -or $proxyPort -gt 65535) { Say 'FAIL INVALID_PORT'; exit 1 }
$exe=Join-Path $root 'tun2socks.exe'
if (!(Test-Path -LiteralPath $exe) -or !(Test-Path -LiteralPath (Join-Path $root 'wintun.dll'))) { Say 'FAIL MISSING_TEST_FILES'; exit 1 }
$curl=Join-Path $env:SystemRoot 'System32\curl.exe'
if (!(Test-Path -LiteralPath $curl)) { Say 'FAIL WINDOWS_CURL_MISSING'; exit 1 }
$dest="$target/32"
$ip='198.18.48.1'
if ((Get-NetRoute -DestinationPrefix $dest -ErrorAction SilentlyContinue) -or (Get-NetIPAddress -IPAddress $ip -ErrorAction SilentlyContinue)) { Say 'FAIL PREEXISTING_ROUTE_OR_ADDRESS'; exit 1 }
$name='VentoAlt-'+[guid]::NewGuid().ToString('N').Substring(0,8)
$proc=$null; $index=$null; $addedRoute=$false; $addedIP=$false; $ok=$false; $clean=$true
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('VentoAlt-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
$envOld=$env:NO_PROXY; $env:NO_PROXY=''
function Probe([bool]$viaProxy) {
  $out=Join-Path $tmp 'body.bin'
  $args=@('-q','-4','--silent','--show-error','--max-time','15','--connect-to',"${hostname}:${port}:${target}:${port}",'--output',$out,'--write-out','%{http_code}|%{size_download}|%{local_ip}')
  if ($viaProxy) { $args+=@('--proxy',"http://127.0.0.1:$proxyPort") } else { $args+=@('--noproxy','*') }
  if ($Fixture) { $args+=@('--cacert',$Cacert) }
  $args+="https://${hostname}:${port}/"
  $result=& $curl @args 2> (Join-Path $tmp 'curl.err')
  $rc=$LASTEXITCODE
  $parts=([string]$result).Trim().Split('|')
  $label=if ($viaProxy){'PROXY_BASELINE'}else{'ALT_TUN'}
  if ($parts.Length -ne 3) { Say "$label FAILED rc=$rc"; return $false }
  $body=0L; [void][long]::TryParse($parts[1],[ref]$body)
  $sourceOK=$true
  if (!$viaProxy) { $sourceOK=($parts[2] -eq $ip) }
  $pass=($rc -eq 0 -and $parts[0] -eq '200' -and $body -ge $expectedMin -and $sourceOK)
  Say "$label rc=$rc http=$($parts[0]) bytes=$body correct_source=$sourceOK pass=$pass"
  return $pass
}
try {
  if (!(Probe $true)) { throw 'BASELINE_FAILED_NO_ROUTE_CHANGED' }
  $proc=Start-Process -FilePath $exe -WorkingDirectory $root -ArgumentList @('--device',"tun://$name",'--proxy',"http://127.0.0.1:$proxyPort",'--mtu','1280','--loglevel','warn') -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $tmp 'core.out') -RedirectStandardError (Join-Path $tmp 'core.err')
  for($i=0;$i -lt 25;$i++){
    $iface=Get-NetIPInterface -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($iface) { $index=[int]$iface.InterfaceIndex; break }
    if ($proc.HasExited) { break }
    Start-Sleep -Seconds 1
  }
  if (!$index) { throw 'ALT_ADAPTER_NOT_READY' }
  Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -NlMtuBytes 1280 -PolicyStore ActiveStore
  New-NetIPAddress -InterfaceIndex $index -IPAddress $ip -PrefixLength 30 -PolicyStore ActiveStore | Out-Null
  $addedIP=$true
  New-NetRoute -InterfaceIndex $index -DestinationPrefix $dest -NextHop '0.0.0.0' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
  $addedRoute=$true
  for($i=0;$i -lt 10;$i++){
    $a=Get-NetIPAddress -InterfaceIndex $index -IPAddress $ip -ErrorAction SilentlyContinue
    if ($a.AddressState -eq 'Preferred') { break }
    Start-Sleep -Milliseconds 500
  }
  Say 'ALT_ROUTE_READY scoped_ipv4_only'
  $ok=Probe $false
} catch { Say ('FAIL '+$_.Exception.Message) }
finally {
  if ($index) {
    if ($addedRoute) { Remove-NetRoute -InterfaceIndex $index -DestinationPrefix $dest -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue }
    if ($addedIP) { Remove-NetIPAddress -InterfaceIndex $index -IPAddress $ip -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue }
  }
  if ($proc -and !$proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue; $proc.WaitForExit(5000) | Out-Null }
  if ($index -and (Get-NetRoute -InterfaceIndex $index -DestinationPrefix $dest -ErrorAction SilentlyContinue)) { $clean=$false }
  if ($index -and (Get-NetIPAddress -InterfaceIndex $index -IPAddress $ip -ErrorAction SilentlyContinue)) { $clean=$false }
  $env:NO_PROXY=$envOld
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
  Say "ALT_CLEANUP pass=$clean"
}
if ($ok -and $clean) { Say 'ALT_TUN_TEST_OK'; exit 0 }
Say 'ALT_TUN_TEST_FAILED'; exit 1
