# Docker
- Compose con healthchecks, limites de CPU/RAM, usuario no root, reinicio controlado.
- Redes separadas: `app-net` y `scanner-net` (interna).
- Servicios pesados (ZAP, Nuclei) en perfiles opcionales; el host tiene poca RAM.
- Secretos por variables de entorno o Docker secrets. `.env` fuera de git.
- Nunca montar docker.sock. Nunca publicar puertos de escaner.
- Host con proxy TLS corporativo (Netskope): la CA puede inyectarse de forma opcional.
