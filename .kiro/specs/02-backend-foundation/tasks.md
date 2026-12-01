# Spec 02 — Backend foundation (agente: backend-engineer)
Depende de: 01 (para integración con BD). Archivos propios: `apps/api/**`.

## Requisitos
- NestJS estricto, `/api/v1`, OpenAPI, `/health`.
- Prisma con tablas: organizations, users, projects, project_assets, authorized_scopes, audit_logs.
- Auth JWT + RBAC. Proyectos y alcance. ScopeGuard con pruebas.

## Tareas
- [ ] 2.1 Scaffold NestJS + TS strict + ESLint + Jest.
- [ ] 2.2 Config validada por entorno (sin secretos por defecto).
- [ ] 2.3 Prisma schema + migración inicial + seed (contraseña por entorno).
- [ ] 2.4 Módulo auth (argon2id, JWT, refresh) + RBAC.
- [ ] 2.5 Módulo projects + assets (CRUD, paginación, DTO).
- [ ] 2.6 ScopeValidator (SSRF) + pruebas unitarias: IP privada, metadatos, redirección, IPv6, esquema.
- [ ] 2.7 Auditoría de operaciones sensibles.
- [ ] 2.8 OpenAPI en `/api/docs`.
Aceptación: `npm run build`, `lint`, `test` con salida real; migración aplicada en BD de Docker.
Paralelizable: 2.4 y 2.6 tras 2.3.
