# Arranca el dashboard Next.js en 127.0.0.1:3000. Logs en .\logs\web.log
$root = Resolve-Path "$PSScriptRoot\..\.."
New-Item -ItemType Directory -Force "$root\logs" | Out-Null
Set-Location "$root\apps\web"
npx next dev -H 127.0.0.1 -p 3000 *> "$root\logs\web.log"
