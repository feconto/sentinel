/**
 * Niveles de intensidad del escaneo (como en Acunetix: se elige al iniciar cada escaneo).
 * Ningun nivel envia payloads destructivos ni hace denegacion de servicio.
 */
export const INTENSITIES = ['low', 'medium', 'high', 'aggressive'] as const;
export type Intensity = (typeof INTENSITIES)[number];

export type ModuleId =
  | 'headers'
  | 'crawler'
  | 'sensitive-paths'
  | 'http-methods'
  | 'cors'
  | 'directory-listing'
  | 'error-disclosure'
  | 'reflected-xss'
  | 'sql-injection-error'
  | 'open-redirect';

export interface IntensityProfile {
  label: string;
  description: string;
  modules: ModuleId[];
  maxPages: number;
  maxDepth: number;
  /** Maximo de parametros a probar con payloads. */
  maxParamProbes: number;
  /** Cantidad de rutas sensibles del diccionario. */
  pathListSize: number;
  maxRequests: number;
  /** Pausa entre peticiones, en ms. */
  delayMs: number;
  requestTimeoutMs: number;
  totalTimeoutMs: number;
}

export const PROFILES: Record<Intensity, IntensityProfile> = {
  low: {
    label: 'Bajo',
    description: 'Solo lectura: cabeceras y cookies de la pagina. Casi sin carga en el objetivo.',
    modules: ['headers'],
    maxPages: 1, maxDepth: 0, maxParamProbes: 0, pathListSize: 0,
    maxRequests: 5, delayMs: 500, requestTimeoutMs: 10_000, totalTimeoutMs: 30_000,
  },
  medium: {
    label: 'Medio',
    description: 'Rastrea enlaces, busca archivos expuestos, metodos HTTP, CORS y listados de directorio.',
    modules: ['headers', 'crawler', 'sensitive-paths', 'http-methods', 'cors', 'directory-listing', 'error-disclosure'],
    maxPages: 25, maxDepth: 2, maxParamProbes: 0, pathListSize: 25,
    maxRequests: 120, delayMs: 200, requestTimeoutMs: 10_000, totalTimeoutMs: 120_000,
  },
  high: {
    label: 'Alto',
    description: 'Agrega pruebas de XSS reflejado, SQLi por error y redireccion abierta sobre parametros y formularios.',
    modules: [
      'headers', 'crawler', 'sensitive-paths', 'http-methods', 'cors', 'directory-listing', 'error-disclosure',
      'reflected-xss', 'sql-injection-error', 'open-redirect',
    ],
    maxPages: 80, maxDepth: 3, maxParamProbes: 40, pathListSize: 60,
    maxRequests: 600, delayMs: 100, requestTimeoutMs: 12_000, totalTimeoutMs: 300_000,
  },
  aggressive: {
    label: 'Agresivo',
    description: 'Cobertura maxima: mas paginas, mas parametros y diccionario completo, a mayor ritmo. Puede cargar el servidor.',
    modules: [
      'headers', 'crawler', 'sensitive-paths', 'http-methods', 'cors', 'directory-listing', 'error-disclosure',
      'reflected-xss', 'sql-injection-error', 'open-redirect',
    ],
    maxPages: 250, maxDepth: 5, maxParamProbes: 150, pathListSize: 200,
    maxRequests: 2500, delayMs: 20, requestTimeoutMs: 15_000, totalTimeoutMs: 900_000,
  },
};

export function isIntensity(v: string): v is Intensity {
  return (INTENSITIES as readonly string[]).includes(v);
}
