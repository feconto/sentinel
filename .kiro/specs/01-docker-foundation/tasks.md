# Spec 01 — Docker foundation (agente: devops-engineer)
Depende de: nada. Archivos propios: `deploy/**`, `.env.example`, `.gitignore`.

## Requisitos
- Perfil `core` levanta postgres y redis sanos en 127.0.0.1.
- Sin secretos en git.

## Tareas
- [ ] 1.1 `.gitignore` y `.env.example` (marcadores, sin valores reales).
- [ ] 1.2 `deploy/compose.yaml` con postgres y redis, healthchecks, límites, volúmenes, `app-net`.
- [ ] 1.3 Validar: `docker compose config`, `up -d`, `ps` healthy, `down`.
Aceptación: salida real de `docker compose ps` con ambos `healthy`.
