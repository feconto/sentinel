# Flujo completo contra el objetivo de laboratorio local (perfil docker "lab").
$root = Resolve-Path "$PSScriptRoot\..\.."
$cred = @{}
Get-Content "$root\.env" | Where-Object { $_ -match '^SEED_ADMIN_(EMAIL|PASSWORD)=' } | ForEach-Object { $k, $v = $_ -split '=', 2; $cred[$k] = $v }
$base = 'http://127.0.0.1:4000/api/v1'
$login = @{ email = $cred.SEED_ADMIN_EMAIL; password = $cred.SEED_ADMIN_PASSWORD } | ConvertTo-Json
$h = @{ Authorization = 'Bearer ' + (Invoke-RestMethod "$base/auth/login" -Method Post -Body $login -ContentType 'application/json').accessToken }

$p = Invoke-RestMethod "$base/projects" -Method Post -Headers $h -ContentType 'application/json' -Body (@{ name = "Lab scan $(Get-Random)"; environment = 'lab' } | ConvertTo-Json)
Invoke-RestMethod "$base/projects/$($p.id)/scopes" -Method Post -Headers $h -ContentType 'application/json' -Body (@{ hostPattern = 'sentinel-lab-target'; allowPrivate = $true } | ConvertTo-Json) | Out-Null
$s = Invoke-RestMethod "$base/projects/$($p.id)/scans" -Method Post -Headers $h -ContentType 'application/json' -Body (@{ url = 'http://sentinel-lab-target/'; profile = 'passive' } | ConvertTo-Json)
"scan $($s.id) status=$($s.status)"
for ($i = 0; $i -lt 15; $i++) {
  Start-Sleep 2
  $s = Invoke-RestMethod "$base/scans/$($s.id)" -Headers $h
  if ($s.status -in 'completed', 'failed') { break }
}
"final status=$($s.status) error=$($s.error) total=$($s.summary.total) http=$($s.summary.coverage.status)"
(Invoke-RestMethod "$base/scans/$($s.id)/findings" -Headers $h).items | ForEach-Object { "  [$($_.severity)] $($_.ruleId) $($_.parameter)" }

try {
  Invoke-RestMethod "$base/projects/$($p.id)/scans" -Method Post -Headers $h -ContentType 'application/json' -Body (@{ url = 'https://evil.com/' } | ConvertTo-Json) | Out-Null
  'out-of-scope scan ACCEPTED (FAIL)'
} catch { "out-of-scope scan -> $($_.Exception.Response.StatusCode.value__)" }
try {
  Invoke-RestMethod "$base/projects/$($p.id)/scans" -Method Post -Headers $h -ContentType 'application/json' -Body (@{ url = 'http://sentinel-lab-target/'; profile = 'full' } | ConvertTo-Json) | Out-Null
  'full profile ACCEPTED (FAIL)'
} catch { "full profile -> $($_.Exception.Response.StatusCode.value__)" }
$cors = Invoke-WebRequest "$base/projects" -Method Options -Headers @{ Origin = 'http://127.0.0.1:3000'; 'Access-Control-Request-Method' = 'GET' } -UseBasicParsing
"CORS allow-origin=$($cors.Headers['Access-Control-Allow-Origin'])"
