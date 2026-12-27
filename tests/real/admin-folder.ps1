# A folder and a file that only administrators can change, and that one account may read and delete. Real Windows.
$ErrorActionPreference = 'Stop'; $bad = 0
function Check($name, $ok) { if ($ok) { "ok   $name" } else { "FAIL $name"; $script:bad++ } }
$pw = 'Tt9!' + [guid]::NewGuid().ToString('N'); $sec = ConvertTo-SecureString $pw -AsPlainText -Force
New-LocalUser -Name ngread -Password $sec | Out-Null; New-LocalUser -Name ngother -Password $sec | Out-Null
$sid = (Get-LocalUser ngread).SID.Value
$d = [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), 'NixGuard Test Folder'); $l = [IO.Path]::Combine($d, 'one.log')
$a = New-Object Security.AccessControl.DirectorySecurity
$a.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FR;;;S-1-3-4)', 'Access, Owner')
[void][IO.Directory]::CreateDirectory($d, $a); [void][IO.Directory]::CreateDirectory($d, $a)
$f = New-Object Security.AccessControl.FileSecurity
$f.SetSecurityDescriptorSddlForm("O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;S-1-3-4)(A;;FRSD;;;$sid)", 'Access, Owner')
function New-Log { (New-Object IO.FileStream($l, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::None, $f)).Dispose() }
New-Log
try { New-Log; Check 'a name that is taken is refused' $false } catch { Check 'a name that is taken is refused' $true }
$ErrorActionPreference = 'Continue'
& { 'hello'; whoami.exe /nosuch } *> $l
"dir:  $((Get-Acl $d).Sddl)"; "file: $((Get-Acl $l).Sddl)"
Check 'the folder belongs to the administrators' ((Get-Acl $d).Sddl -like 'O:BA*')
Check 'the file belongs to the administrators' ((Get-Acl $l).Sddl -like 'O:BA*')
Check 'writing kept the rules of the file' ((Get-Acl $l).Sddl -like "*$sid*" -and (Get-Acl $l).AreAccessRulesProtected)
Check 'text comes back' ([IO.File]::ReadAllText($l).StartsWith('hello'))
$node = (Get-Command node).Source
function As($user, $exe, $arguments) {
  $c = New-Object Management.Automation.PSCredential($user, $sec)
  $p = Start-Process -FilePath $exe -ArgumentList $arguments -Credential $c -WorkingDirectory 'C:\' -PassThru -Wait -WindowStyle Hidden
  $p.ExitCode
}
$js = "C:\Users\Public\t.js"
@'
const fs = require('fs'), [,, what, f] = process.argv;
try {
  if (what === 'read') process.exit(fs.existsSync(f) && fs.readFileSync(f).length > 5 ? 0 : 3);
  if (what === 'append') fs.appendFileSync(f, 'x');
  if (what === 'new') fs.writeFileSync(f + '.new', 'x');
  if (what === 'rename') fs.renameSync(f, 'C:\\Users\\Public\\moved.log');
  if (what === 'renamehere') fs.renameSync(f, f + '.2');
  if (what === 'unlink') fs.unlinkSync(f);
  process.exit(0);
} catch (e) { process.exit(4); }
'@ | Set-Content -Encoding ascii $js
$q = '"' + $l + '"'
Check 'the account that asked reads it' ((As 'ngread' $node @($js, 'read', $q)) -eq 0)
Check 'another account does not' ((As 'ngother' $node @($js, 'read', $q)) -ne 0)
foreach ($w in 'append', 'new', 'renamehere') { Check "the account that asked cannot: $w" ((As 'ngread' $node @($js, $w, $q)) -eq 4) }
Check 'nor change its rules' ((As 'ngread' 'icacls.exe' @($q, '/grant', 'ngread:F')) -ne 0)
"node unlink: $(As 'ngread' $node @($js, 'unlink', $q))"
if (-not [IO.File]::Exists($l)) { New-Log }
$e = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("[IO.File]::Delete('$l'); if ([IO.File]::Exists('$l')) { exit 5 }"))
Check 'and it can delete it' ((As 'ngread' 'powershell.exe' @('-NoProfile', '-EncodedCommand', $e)) -eq 0 -and -not [IO.File]::Exists($l))
$s = Join-Path $env:TEMP 't.ps1'
foreach ($t in @(@('exit 3', 1), @('exit 0', 0), @('cmd /c exit 5; "x"', 0), @('throw "no"', 1))) {
  Set-Content $s $t[0]; try { & $s *> $null; $c = [int](-not $?) } catch { $c = 1 }
  Check "a script that does '$($t[0])' gives $($t[1])" ($c -eq $t[1])
}
"sid text: $(whoami.exe /user /fo csv /nh)"
exit $bad
