

# watchtower-sentinel

Monitor de seguridad ligero para servidores Linux, escrito en Go. Sigue en tiempo real el registro de acceso de Nginx, rastrea las IPs de clientes vistas por primera vez, monitorea la presión de CPU/RAM, inspecciona procesos sospechosos y envía alertas concisas por Telegram.

## Ejecución

```bash
cp .env.example .env
docker compose up -d --build
```

## Notas

- Por defecto, monta los registros de Nginx del host y `/proc` dentro del contenedor.
- Cada mensaje de Telegram incluye `SERVER_LOCATION`, `SERVER_NAME`, el nombre de host, la gravedad, el motivo y la marca de tiempo.
- Endpoint principal de estado: `http://127.0.0.1:8081/healthz`
