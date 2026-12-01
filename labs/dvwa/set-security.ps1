# Pone el nivel de seguridad de DVWA (afecta a la sesion que use la MISMA cookie 'security').
# DVWA guarda 'security' como cookie propia en el navegador, independiente de PHPSESSID;
# por eso hay que fijarla con la cuenta y conservarla para que el escaneo autenticado la reciba.
param([ValidateSet('low','medium','high','impossible')][string]$Level = 'low')
$ws = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$lp = Invoke-WebRequest http://127.0.0.1:4280/login.php -WebSession $ws -UseBasicParsing
$tok = [regex]::Match($lp.Content, "user_token. value=.([a-f0-9]+)").Groups[1].Value
Invoke-WebRequest http://127.0.0.1:4280/login.php -Method Post -WebSession $ws -UseBasicParsing -Body @{username='admin';password='password';Login='Login';user_token=$tok} | Out-Null
$sp = Invoke-WebRequest http://127.0.0.1:4280/security.php -WebSession $ws -UseBasicParsing
$tok2 = [regex]::Match($sp.Content, "user_token. value=.([a-f0-9]+)").Groups[1].Value
Invoke-WebRequest http://127.0.0.1:4280/security.php -Method Post -WebSession $ws -UseBasicParsing -Body @{security=$Level;seclev_submit='Submit';user_token=$tok2} | Out-Null
$check = Invoke-WebRequest http://127.0.0.1:4280/security.php -WebSession $ws -UseBasicParsing
[regex]::Match($check.Content, 'currently.{0,60}').Value
