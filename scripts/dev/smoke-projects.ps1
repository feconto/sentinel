# Prueba rapida en vivo del modulo projects contra la API en Docker (127.0.0.1:4000).
$root = Resolve-Path "$PSScriptRoot\..\.."
$envLines = Get-Content "$root\.env" | Where-Object { $_ -match '^SEED_ADMIN_(EMAIL|PASSWORD)=' }
$cred = @{}
$envLines | ForEach-Object { $k, $v = $_ -split '=', 2; $cred[$k] = $v }
$base = 'http://127.0.0.1:4000/api/v1'
$login = @{ email = $cred.SEED_ADMIN_EMAIL; password = $cred.SEED_ADMIN_PASSWORD } | ConvertTo-Json
$token = (Invoke-RestMethod "$base/auth/login" -Method Post -Body $login -ContentType 'application/json').accessToken
$h = @{ Authorization = "Bearer $token" }

function Call($m, $u, $body) {
  try {
    $args2 = @{ Uri = "$base$u"; Method = $m; Headers = $h; UseBasicParsing = $true; ContentType = 'application/json' }
    if ($body) { $args2.Body = ($body | ConvertTo-Json) }
    $r = Invoke-WebRequest @args2
    Write-Output "$m $u -> $($r.StatusCode)"
    return ($r.Content | ConvertFrom-Json)
  } catch {
    Write-Output "$m $u -> $($_.Exception.Response.StatusCode.value__)"
  }
}

$p = Call POST '/projects' @{ name = "Lab $(Get-Random)"; environment = 'lab' } | Where-Object { $_ -isnot [string] }
$id = $p.id
Call POST "/projects/$id/scopes" @{ hostPattern = 'example.com' } | Where-Object { $_ -is [string] }
Call POST "/projects/$id/assets" @{ baseUrl = 'https://example.com/' } | Where-Object { $_ -is [string] }
Call POST "/projects/$id/assets" @{ baseUrl = 'http://10.0.0.1/' } | Where-Object { $_ -is [string] }
Call POST "/projects/$id/assets" @{ baseUrl = 'https://evil.com' } | Where-Object { $_ -is [string] }
Call GET '/projects?page=1&pageSize=5' $null | Where-Object { $_ -is [string] }
Call GET '/projects?pageSize=500' $null | Where-Object { $_ -is [string] }
try { Invoke-WebRequest "$base/projects" -UseBasicParsing | Out-Null } catch { "GET /projects sin token -> $($_.Exception.Response.StatusCode.value__)" }
