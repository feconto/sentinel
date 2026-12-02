# Request Comparison — manual vs. motor integrado

## Script manual que si disparo el error SQL (primera vez)
```js
const params = new URLSearchParams({ security: 'low', seclev_submit: 'Submit', user_token: tok });
await authed({ url: '.../security.php', method: 'POST', body: params.toString() });
await authed({ url: ".../vulnerabilities/sqli/?id=1'&Submit=Submit" });
```
Usaba el MISMO cliente HTTP (`createClient`), la MISMA jarra de cookies, pero:
- el `security.php` se llamaba UNA SOLA VEZ al inicio del script, antes de cualquier
  otra peticion — nunca se visitaba `logout.php` en medio;
- la URL de prueba incluia `Submit=Submit` a mano, puesto directo en el string;
- nunca pasaba por `extractForms()`, por lo que el filtro que excluia el boton submit
  nunca entraba en juego.

## Motor integrado (antes de las correcciones)
```
login -> security.php (ajuste) -> crawl() [37 paginas, incluye logout.php] -> parameterProbes()
```
Diferencias encontradas, una por una:

| Punto | Manual | Motor (antes) | Motor (despues) |
|---|---|---|---|
| Sesion al llegar a `/sqli/` | recien autenticada | invalidada por visitar `logout.php` antes | nunca visita logout |
| Campo `Submit` | puesto a mano en la URL | excluido por `extractForms` | incluido, marcado "no atacar" |
| Fragmento `#` en la accion | nunca aparecia (URL escrita a mano) | quedaba al final de la URL armada | se quita con `.hash = ''` |
| Cookie `security=low` | absorbida a mano con `jar.absorb(resp)` | nunca se absorbia en `runPostLoginSetup` | se absorbe tras el GET y el POST |

## Por que el request SI llegaba pero sin efecto
Antes de los arreglos 2 y 3, la peticion SI llegaba a DVWA (status 200), pero:
- sin `Submit=Submit`, el codigo PHP de `sqli/source/low.php` nunca ejecuta la consulta
  (responde la pagina en blanco con el campo vacio);
- con el fragmento `#` colgando, la query que el servidor via tenia un caracter extra
  que podia alterar el resultado en otras paginas con logica mas estricta.

Antes del arreglo 1 (logout), para cuando `parameterProbes` corria, CUALQUIER peticion
devolvia 302 a `login.php`, sin importar el payload: el baseline y el intento con payload
daban el mismo resultado (ambos 302 vacios), asi que `SQL_ERRORS.test(r.body)` era `false`
en ambos y nunca podia dispararse un hallazgo.
