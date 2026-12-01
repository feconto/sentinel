# Escaneres
- Interfaz `ScannerEngine`: prepare, run, collect, normalize, cancel.
- Perfiles: passive, standard, authenticated, api, full. Tasas conservadoras, solo chequeos seguros.
- Guardar salida cruda como evidencia; normalizar a hallazgo propio.
- No declarar cobertura autenticada si se perdio la sesion.
- Huella estable por hallazgo: id normalizado + activo + endpoint + parametro.
- Solo objetivos de laboratorio local durante el desarrollo.
