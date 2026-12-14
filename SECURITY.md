# Política de seguridad

## Versiones con soporte

VIGÍA-SOC está en desarrollo activo (beta). El soporte de seguridad se ofrece para la última versión publicada.

| Versión | Soporte |
|---|---|
| 0.1.x | ✅ |
| < 0.1 | ❌ |

## Cómo reportar una vulnerabilidad

**Por favor, no abras un issue público para una vulnerabilidad de seguridad.** La divulgación responsable protege a quienes usan el proyecto mientras se prepara una corrección.

Usa uno de estos canales privados:

1. **Recomendado:** la función *Report a vulnerability* de GitHub (pestaña **Security** → **Report a vulnerability**), que abre un aviso privado entre tú y los mantenedores.
2. Si esa opción no está disponible, contacta de forma privada al mantenedor del repositorio.

Incluye, en lo posible:

- Una descripción de la vulnerabilidad y su impacto.
- Pasos para reproducirla (prueba de concepto).
- La versión afectada y el entorno (sistema operativo, versión de Python).

## Qué esperar

- **Acuse de recibo** en un plazo razonable.
- Evaluación y, si procede, una corrección coordinada antes de la divulgación pública.
- Reconocimiento del crédito a quien reporte, si así lo desea.

## Alcance

VIGÍA-SOC es una herramienta defensiva que corre **localmente** y escucha solo en `127.0.0.1`. Recuerda que:

- Exponer el panel fuera de `localhost` es responsabilidad de quien lo despliega y queda fuera del diseño previsto.
- La recolección de telemetría y la contención de procesos deben hacerse solo sobre activos propios o con autorización.

Gracias por ayudar a mantener VIGÍA-SOC seguro para toda la comunidad.
