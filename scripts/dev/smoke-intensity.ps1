# Prueba los 4 niveles de intensidad contra el laboratorio local (sin login: AUTH_MODE=local).
$base = 'http://127.0.0.1:4000/api/v1'
$ct = 'application/json'
$p = Invoke-RestMethod "$base/projects" -Method Post -ContentType $ct -Body (@{ name = "Lab niveles $(Get-Random)"; environment = 'lab' } | ConvertTo-Json)
Invoke-RestMethod "$base/projects/$($p.id)/scopes" -Method Post -ContentType $ct -Body (@{ hostPattern = 'sentinel-lab-target'; allowPrivate = $true } | ConvertTo-Json) | Out-Null
foreach ($lvl in 'low', 'medium', 'high', 'aggressive') {
  $s = Invoke-RestMethod "$base/projects/$($p.id)/scans" -Method Post -ContentType $ct -Body (@{ url = 'http://sentinel-lab-target/'; profile = $lvl } | ConvertTo-Json)
  for ($i = 0; $i -lt 90; $i++) {
    Start-Sleep 2
    $s = Invoke-RestMethod "$base/scans/$($s.id)"
    if ($s.status -in 'completed', 'failed') { break }
  }
  $c = $s.summary.coverage
  "== $lvl -> $($s.status) $($s.error) | hallazgos=$($s.summary.total) peticiones=$($c.requests) paginas=$($c.pagesCrawled) params=$($c.paramsTested)"
  $rules = (Invoke-RestMethod "$base/scans/$($s.id)/findings").items | ForEach-Object { "$($_.severity):$($_.ruleId)" }
  "   " + (($rules | Sort-Object -Unique) -join ', ')
}
