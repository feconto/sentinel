# Arranca la API local leyendo .env (escucha solo en 127.0.0.1:4000). Logs en .\logs\api.log
$root = Resolve-Path "$PSScriptRoot\..\.."
Get-Content "$root\.env" | Where-Object { $_ -match '^[A-Z_]+=' } | ForEach-Object {
  $k, $v = $_ -split '=', 2; Set-Item "env:$k" $v
}
New-Item -ItemType Directory -Force "$root\logs" | Out-Null
Set-Location "$root\apps\api"
node dist/main.js *> "$root\logs\api.log"
