# Inicializa la base de DVWA (equivale a pulsar "Create / Reset Database" en /setup.php).
$base = 'http://127.0.0.1:4280'
$ws = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$page = Invoke-WebRequest "$base/setup.php" -WebSession $ws -UseBasicParsing
$token = [regex]::Match($page.Content, "name='user_token' value='([a-f0-9]+)'").Groups[1].Value
if (-not $token) { 'No se encontro user_token en setup.php'; exit 1 }
$r = Invoke-WebRequest "$base/setup.php" -Method Post -WebSession $ws -UseBasicParsing `
  -Body @{ create_db = 'Create / Reset Database'; user_token = $token }
if ($r.Content -match 'Setup successful') { 'DVWA: base creada' } else { 'DVWA: setup sin confirmacion' }
$login = Invoke-WebRequest "$base/login.php" -UseBasicParsing
"login.php -> $($login.StatusCode)"
