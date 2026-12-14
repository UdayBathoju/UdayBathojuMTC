# Read-only local Windows cryptographic inventory. No network, persistence or elevation.
param([string]$OutputPath = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'live-cbom-host.json'))
$ErrorActionPreference='Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows only.' }
Write-Host 'Windows 10/11 or Windows Server; PowerShell 5.1/7. Accessible certificate metadata, system libraries and TLS configuration only. No keys, personal files or upload.'
if ((Read-Host 'Type ALLOW to consent') -cne 'ALLOW') { return }
$assets = New-Object 'System.Collections.Generic.List[object]'
$limits = New-Object 'System.Collections.Generic.List[string]'
function Add-Asset($kind,$name,$location,$usage,$evidence,$pqc,$recommendation) {
 $assets.Add([ordered]@{kind=$kind;name=$name;location=$location;usage=$usage;evidence=$evidence;pqc=$pqc;recommendation=$recommendation})
}
foreach ($store in @('CurrentUser\My','CurrentUser\Root','CurrentUser\CA','LocalMachine\My','LocalMachine\Root','LocalMachine\CA')) {
 try {
  $groups = @(Get-ChildItem -LiteralPath ("Cert:\"+$store) | Group-Object { $_.PublicKey.Oid.Value+' / '+$_.SignatureAlgorithm.Value })
  foreach ($g in $groups) {
   $c=$g.Group[0]; $oid=$c.PublicKey.Oid.Value
   $risk=if($oid -in @('1.2.840.113549.1.1.1','1.2.840.113549.1.1.10','1.2.840.10045.2.1','1.2.840.10040.4.1','1.3.101.112','1.3.101.113')){'Quantum-vulnerable'}else{'Unknown'}
   Add-Asset 'certificate' "$($g.Count) certificate(s): $oid / $($c.SignatureAlgorithm.Value)" ("Cert:\"+$store) 'Stored certificates; application binding unknown' 'Inventory' $risk 'Map trust dependencies and evaluate ML-DSA interoperability.'
  }
 } catch { $limits.Add("Store inaccessible: $store") }
}
foreach($dll in @('bcrypt.dll','ncrypt.dll','crypt32.dll','schannel.dll')){
 try { $f=Get-Item -LiteralPath (Join-Path ([Environment]::SystemDirectory) $dll); Add-Asset 'library' "$dll $($f.VersionInfo.FileVersion)" "System32/$dll" 'Installed component; process use unknown' 'Inventory' 'Unknown' 'Check vendor PQC capability and application adoption.' } catch {$limits.Add("Could not inspect $dll")}
}
try { if(Get-Command Get-TlsCipherSuite -ErrorAction SilentlyContinue){foreach($s in @(Get-TlsCipherSuite)){if($s.Name){Add-Asset 'algorithm' $s.Name 'Schannel' 'Listed suite; negotiation not observed' 'Capability' 'Review' 'Test TLS 1.3 and hybrid groups separately.'}}}else{$limits.Add('Get-TlsCipherSuite unavailable.')} }catch{$limits.Add('Cipher enumeration failed.')}
foreach($v in @('TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3')){foreach($role in @('Client','Server')){ $p="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$v\$role";try{if(Test-Path -LiteralPath $p){$x=Get-ItemProperty -LiteralPath $p;Add-Asset 'protocol' $v "Schannel registry / $role" "Explicit settings Enabled=$($x.Enabled); DisabledByDefault=$($x.DisabledByDefault)" 'Configuration' 'Review' 'Validate effective policy and runtime negotiation.'}}catch{$limits.Add("Could not read $v $role")}}}
$limits.Add('No runtime tracing, private keys, third-party app inventory, or native PQC negotiation testing. Missing registry values do not prove effective defaults.')
$report=[ordered]@{mode='host';environment='Windows';target='Local Windows device';timestamp=[DateTime]::UtcNow.ToString('o');assets=@($assets.ToArray());limitations=@($limits.ToArray())}
if(Test-Path -LiteralPath $OutputPath){throw 'Report exists; choose another OutputPath.'}
$report | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $OutputPath -Encoding utf8 -NoClobber
Write-Host "Report saved to $OutputPath. Import it locally, then delete script/report if desired. No background process remains."
