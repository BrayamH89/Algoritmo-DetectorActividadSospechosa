/**
 * Detección de actividad sospechosa en logs.
 * Detecta fuerza bruta, tráfico masivo y endpoints anómalos.
 */

function detectarActividadSospechosa(logs, config) {
  const {
    max_requests_per_minute = 60,
    max_failed_logins = 3,
    suspicious_endpoints = [],
    time_window = 5 * 60 * 1000, // 5 minutos
    suspicious_endpoint_threshold = 50,
  } = config;

  const sospechosas = new Set();
  const ataques_fuerza_bruta = [];
  const endpoints_bajo_ataque = new Map();
  const anomalias_detectadas = [];

  // Agrupamos logs por IP
  const logsPorIP = {};
  for (const log of logs) {
    if (!logsPorIP[log.ip]) logsPorIP[log.ip] = [];
    logsPorIP[log.ip].push(log);
  }

  // Revisamos cada IP
  for (const [ip, registros] of Object.entries(logsPorIP)) {
    registros.sort((a, b) => a.timestamp - b.timestamp);

    // 1️⃣ Detección de fuerza bruta (fallos consecutivos en login)
    const fallos = registros.filter(r => r.status === 401 && r.endpoint.includes('/login'));
    if (fallos.length >= max_failed_logins) {
      sospechosas.add(ip);
      ataques_fuerza_bruta.push({
        ip,
        fallos: fallos.length,
        primer_fallo: new Date(fallos[0].timestamp).toISOString(),
        ultimo_fallo: new Date(fallos[fallos.length - 1].timestamp).toISOString(),
      });
    }

    // 2️⃣ Detección de tráfico masivo en endpoints sensibles
    const recientes = registros.filter(
      r => Date.now() - r.timestamp <= time_window && suspicious_endpoints.includes(r.endpoint)
    );

    if (recientes.length > suspicious_endpoint_threshold) {
      sospechosas.add(ip);
      const endpointFrecuente = recientes[0].endpoint;
      endpoints_bajo_ataque.set(endpointFrecuente, (endpoints_bajo_ataque.get(endpointFrecuente) || 0) + recientes.length);
    }

    // 3️⃣ Anomalías generales (respuesta muy rápida o muy lenta)
    for (const r of registros) {
      if (r.response_time < 10 || r.response_time > 2000) {
        anomalias_detectadas.push({
          ip,
          endpoint: r.endpoint,
          response_time: r.response_time,
          timestamp: new Date(r.timestamp).toISOString(),
        });
      }
    }
  }

  return {
    ips_sospechosas: [...sospechosas],
    ataques_fuerza_bruta,
    endpoints_bajo_ataque: Object.fromEntries(endpoints_bajo_ataque),
    anomalias_detectadas,
    total_eventos_sospechosos:
      sospechosas.size + ataques_fuerza_bruta.length + endpoints_bajo_ataque.size + anomalias_detectadas.length,
  };
}

// ---------------------------
// Ejemplo de uso
// ---------------------------
if (require.main === module) {
  console.log('--- Ejemplo detectarActividadSospechosa ---');
  const logs = [
    { ip: '1.1.1.1', endpoint: '/api/login', timestamp: Date.now() - 4000, status: 401, user_agent: 'Mozilla/5.0', response_time: 150 },
    { ip: '1.1.1.1', endpoint: '/api/login', timestamp: Date.now() - 3000, status: 401, user_agent: 'Mozilla/5.0', response_time: 120 },
    { ip: '1.1.1.1', endpoint: '/api/login', timestamp: Date.now() - 2000, status: 401, user_agent: 'Mozilla/5.0', response_time: 100 },
    { ip: '2.2.2.2', endpoint: '/api/admin', timestamp: Date.now() - 5000, status: 200, user_agent: 'HealthBot/2.0', response_time: 20 },
    { ip: '3.3.3.3', endpoint: '/api/login', timestamp: Date.now() - 1000, status: 200, user_agent: 'Mozilla/5.0', response_time: 80 },
  ];

  // Añadimos 120 accesos simulados a /api/admin desde una misma IP
  for (let i = 0; i < 120; i++) {
    logs.push({
      ip: '9.9.9.9',
      endpoint: '/api/admin',
      timestamp: Date.now() - (i * 1000),
      status: 200,
      user_agent: 'MassClient/1.0',
      response_time: 30,
    });
  }

  const config = {
    max_requests_per_minute: 60,
    max_failed_logins: 3,
    suspicious_endpoints: ['/api/login', '/api/admin'],
    time_window: 5 * 60 * 1000,
    suspicious_endpoint_threshold: 50,
  };

  const reporte = detectarActividadSospechosa(logs, config);
  console.log(JSON.stringify(reporte, null, 2));
}

module.exports = { detectarActividadSospechosa };

/*
🔍 RESULTADO ESPERADO (aproximado):

--- Ejemplo detectarActividadSospechosa ---
{
  "ips_sospechosas": [
    "1.1.1.1",
    "9.9.9.9"
  ],
  "ataques_fuerza_bruta": [
    {
      "ip": "1.1.1.1",
      "fallos": 3,
      "primer_fallo": "2025-10-23T23:52:20.272Z",
      "ultimo_fallo": "2025-10-23T23:52:22.272Z"
    }
  ],
  "endpoints_bajo_ataque": {
    "/api/admin": 120
  },
  "anomalias_detectadas": [],
  "total_eventos_sospechosos": 4
}
*/
