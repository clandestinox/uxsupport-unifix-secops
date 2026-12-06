# Unifix SecOps

> Respaldo técnico del proyecto, generado el 2026-12-06.

Plataforma de gestión de seguridad compuesta por un backend Python, un frontend React/Vite con Tailwind y PostgreSQL. Provee una interfaz centralizada para inventario y hallazgos de seguridad.

![Stack](https://img.shields.io/badge/stack-fastapi%20%7C%20uvicorn%20%7C%20sqlalchemy%20%7C%20asyncpg%20%7C%20paramiko-blue)

## Contenido

- [Arquitectura](#arquitectura)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Requisitos](#requisitos)
- [Despliegue](#despliegue)
- [Variables de entorno](#variables-de-entorno)
- [Operación](#operación)
- [Seguridad y datos excluidos](#seguridad-y-datos-excluidos)

## Arquitectura

| Servicio | Imagen / Build | Puertos | Depende de |
|---|---|---|---|
| `db` | `postgres:16-alpine` | 5432:5432 | — |
| `backend` | `build: ./backend` | 8000:8000 | db |
| `frontend` | `build: ./frontend` | 80:80 | backend |

**Características principales**

- Backend Python (API REST)
- Frontend React + Vite + Tailwind
- PostgreSQL 16
- Arquitectura contenerizada con Compose

## Estructura del proyecto

```text
├── backend/  (13 archivos)
├── frontend/  (18 archivos)
├── README.md
├── docker-compose.yml
```

## Requisitos

- Docker Engine 24 o superior
- Docker Compose v2 (`docker compose`)
- Acceso a las imágenes y registros utilizados por los servicios

## Despliegue

```bash
# 1. Preparar variables de entorno
# revisar y crear .env si el compose lo requiere

# 2. Levantar el stack
docker compose up -d

# 3. Verificar estado y logs
docker compose ps
docker compose logs -f --tail=100
```

## Variables de entorno

El proyecto no incluye un archivo `.env.example`. Revisar el compose para detectar variables requeridas.

## Operación

```bash
docker compose restart <servicio>   # reiniciar un servicio
docker compose pull && docker compose up -d   # actualizar imágenes
docker compose down                # detener el stack (conserva volúmenes)
```

## Seguridad y datos excluidos

Este repositorio fue preparado como respaldo de código y configuración. Se excluyeron deliberadamente:

- Bases de datos, dumps SQL, archivos SQLite y volúmenes de datos (`volumes/`, `db_data/`, `pgdata/`, etc.).
- Archivos `.env` reales, certificados, claves privadas y material criptográfico.
- Credenciales y secretos embebidos en archivos de configuración; los valores fueron reemplazados por `CHANGE_ME`.
- Directorios de runtime (`data/`, `uploads/`, `logs/`, `storage/`, `node_modules/`, artefactos de build).

Antes de desplegar, completar las variables en `.env` con las credenciales del entorno y rotar cualquier secreto que haya estado expuesto.

## Origen

- **Host:** `10.250.10.25`
- **Ruta original:** `/opt/unifix-secops`
- **Fecha de respaldo:** 2026-12-06

---
_Respaldo técnico de proyecto interno. Todos los derechos reservados._
