# Arquitectura SENTINEL AI
- Plataforma defensiva de seguridad web. Solo objetivos propios o autorizados.
- Monorepo: `apps/api` (NestJS), `apps/web` (Next.js), `deploy/` (Docker), `docs/`.
- Modulos NestJS por dominio (`projects`, `assets`, `scans`, `scanner-engines`, `findings`, `logs`, `ai`, `audit`...). Infraestructura separada de la logica.
- Escaneres siempre por adaptador. Nunca acoplar a un formato de salida.
- IA siempre tras la interfaz `AIProvider`. Sin modelos locales obligatorios.
- Cambios de arquitectura: solo los aprueba `sentinel-architect`, con ADR en `docs/decisions/`.
- MVP simple: no agregar servicios ni dependencias sin motivo documentado.
