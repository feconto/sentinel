# Escanea DVWA con intento de login: credenciales de prueba tal como las pasa el usuario.
param([string]$Level = 'high')
$base = 'http://127.0.0.1:4000/api/v1'
$ct = 'application/json'
$hostPattern = 'host.docker.internal'

$p = (Invoke-RestMethod "$base/projects?pageSize=100").items | Where-Object { $_.name -eq 'DVWA Lab' } | Select-Object -First 1
if (-not $p) {
  $p = Invoke-RestMethod "$base/projects" -Method Post -ContentType $ct -Body (@{ name = 'DVWA Lab'; environment = 'lab' } | ConvertTo-Json)
}
$scopes = @(Invoke-RestMethod "$base/projects/$($p.id)/scopes")
if (-not ($scopes | Where-Object { $_.hostPattern -eq $hostPattern })) {
  Invoke-RestMethod "$base/projects/$($p.id)/scopes" -Method Post -ContentType $ct -Body (@{ hostPattern = $hostPattern; allowPrivate = $true } | ConvertTo-Json) | Out-Null
}

$credentials = "admin:password1`njuan:pass123`nadmin:password"
$body = @{
  url         = 'http://host.docker.internal:4280/index.php'
  profile     = $Level
  loginUrl    = 'http://host.docker.internal:4280/login.php'
  credentials = $credentials
} | ConvertTo-Json

$s = Invoke-RestMethod "$base/projects/$($p.id)/scans" -Method Post -ContentType $ct -Body $body
for ($i = 0; $i -lt 150; $i++) {
  Start-Sleep 2
  $s = Invoke-RestMethod "$base/scans/$($s.id)"
  if ($s.status -in 'completed', 'failed') { break }
}
$c = $s.summary.coverage
"$Level -> $($s.status) $($s.error)"
"login: attempted=$($c.auth.attempted) ok=$($c.auth.ok) username=$($c.auth.username) reason=$($c.auth.reason)"
"hallazgos=$($s.summary.total) peticiones=$($c.requests) paginas=$($c.pagesCrawled)"
((Invoke-RestMethod "$base/scans/$($s.id)/findings").items | ForEach-Object { "$($_.severity):$($_.ruleId) $($_.endpoint)" } | Sort-Object -Unique) -join "`n"
"scan: http://127.0.0.1:3000/scans/$($s.id)"
