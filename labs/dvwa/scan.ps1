# Escanea DVWA desde SENTINEL como objetivo externo (nivel por parametro, Medio por defecto).
# Requiere: DVWA levantado (labs/dvwa/compose.yaml) y SENTINEL en marcha.
param([string]$Level = 'medium')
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

$s = Invoke-RestMethod "$base/projects/$($p.id)/scans" -Method Post -ContentType $ct -Body (@{ url = 'http://host.docker.internal:4280/'; profile = $Level } | ConvertTo-Json)
for ($i = 0; $i -lt 120; $i++) {
  Start-Sleep 2
  $s = Invoke-RestMethod "$base/scans/$($s.id)"
  if ($s.status -in 'completed', 'failed') { break }
}
$c = $s.summary.coverage
"$Level -> $($s.status) $($s.error) | hallazgos=$($s.summary.total) peticiones=$($c.requests) paginas=$($c.pagesCrawled)"
((Invoke-RestMethod "$base/scans/$($s.id)/findings").items | ForEach-Object { "$($_.severity):$($_.ruleId)" } | Sort-Object -Unique) -join ', '
"scan: http://127.0.0.1:3000/scans/$($s.id)"
