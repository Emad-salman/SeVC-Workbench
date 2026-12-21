[CmdletBinding()]param([ValidateSet('Local','GitHub','Accept')][string]$Mode='Local')
$ErrorActionPreference='Stop'
$web=Join-Path $PSScriptRoot 'apps\web'
$node=(Get-Command node.exe).Source
if(!(Test-Path -LiteralPath "$web\dist\workbench-5d\workbench-5d.html")){throw 'Presentation build missing. Run the Stage 5D setup once.'}
function Invoke-WorkbenchPhase([string]$which,[bool]$accept,[string]$session){
  foreach($port in 8765,8766){
    if(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue){throw "Port $port is occupied. Stop your preview first."}
  }
  $secret=$null;$ptr=[IntPtr]::Zero;$proc=$null
  $stopFile=Join-Path ([IO.Path]::GetTempPath()) ('sevc-stop-'+[guid]::NewGuid().ToString('N'))
  try{
    if($which -eq 'github'){
      $secret=Read-Host 'Repository-scoped read-only GitHub token' -AsSecureString
      if($secret.Length -lt 1 -or $secret.Length -gt 512){throw 'Empty or invalid credential length. Use -Mode Local for offline operation.'}
      $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
      for($i=0;$i -lt $secret.Length;$i++){$b=[Runtime.InteropServices.Marshal]::ReadInt16($ptr,2*$i);if($b -lt 33 -or $b -gt 126){throw 'Credential contains an invalid character.'}}
    }
    $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=$node;$si.WorkingDirectory=$web
    $phase=if($accept){'accept'}else{'normal'}
    $si.Arguments='host\run-5d.mjs '+$which+' "'+$stopFile+'" '+$phase+' '+$session
    $si.UseShellExecute=$false;$si.RedirectStandardInput=$true
    $si.EnvironmentVariables.Clear()
    foreach($key in 'SystemRoot','WINDIR','SystemDrive','ComSpec','Path','PATHEXT','TEMP','TMP','ProgramFiles','ProgramFiles(x86)','LOCALAPPDATA','USERPROFILE'){
      $v=[Environment]::GetEnvironmentVariable($key);if($v){$si.EnvironmentVariables[$key]=$v}
    }
    $proc=[Diagnostics.Process]::Start($si);$pipe=$proc.StandardInput.BaseStream
    try{if($secret){for($i=0;$i -lt $secret.Length;$i++){$pipe.WriteByte([byte][Runtime.InteropServices.Marshal]::ReadInt16($ptr,2*$i))}};$pipe.Flush()}finally{$pipe.Close()}
    if($ptr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr);$ptr=[IntPtr]::Zero}
    if($secret){$secret.Dispose();$secret=$null}
    while(!$proc.WaitForExit(250)){}
    if($proc.ExitCode -ne 0){throw "Workbench exited with code $($proc.ExitCode)."}
  }finally{
    if($ptr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)}
    if($secret){$secret.Dispose()}
    if($proc){
      if(!$proc.HasExited){[IO.File]::WriteAllText($stopFile,'stop');[void]$proc.WaitForExit(20000)}
      if($proc.HasExited -and [IO.File]::Exists($stopFile)){[IO.File]::Delete($stopFile)}
      $proc.Dispose()
    }
  }
}
$id=[guid]::NewGuid().ToString('N')
if($Mode -eq 'Accept'){
  $baseline=Get-Content -LiteralPath "$PSScriptRoot\apps\web\stage5d-guard.json" -Raw | ConvertFrom-Json
  function Check-Guard{
    foreach($kv in $baseline.PSObject.Properties){
      if((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $kv.Name) -Algorithm SHA256).Hash -ine $kv.Value){throw "Protected file changed: $($kv.Name)"}
    }
  }
  Check-Guard
  Invoke-WorkbenchPhase 'local' $true $id
  Invoke-WorkbenchPhase 'github' $true $id
  Check-Guard
  $base=Join-Path $PSScriptRoot 'reports'
  $local=Get-Content -LiteralPath "$base\stage5d-$id-local.json" -Raw | ConvertFrom-Json
  $git=Get-Content -LiteralPath "$base\stage5d-$id-github.json" -Raw | ConvertFrom-Json
  if(!$local.local -or !$git.realGitHubDisconnect -or !$git.unenrolledRejected -or !$git.localAfterDisconnect -or $git.expiryElapsedMs -lt 900000){throw 'Incomplete acceptance evidence.'}
  $report=Join-Path $base "stage5d-final-$id.json"
  $hash=(Get-FileHash -LiteralPath "$web\stage5d-guard.json" -Algorithm SHA256).Hash.ToLowerInvariant()
  [IO.File]::WriteAllText($report,([ordered]@{status='PASS';run=$id;endedUtc=[DateTime]::UtcNow.ToString('o');guard_sha256=$hash;local=$local;github=$git;test_dataset_opened=$false}|ConvertTo-Json -Depth 7),[Text.UTF8Encoding]::new($false))
  Write-Host "STAGE5D_FINAL_PASS | paste, upload, GitHub | expiry, unenrolled, outage, responsive layout | frozen hashes unchanged"
  Write-Host "Report: $report"
}else{Invoke-WorkbenchPhase $Mode.ToLowerInvariant() $false $id}
