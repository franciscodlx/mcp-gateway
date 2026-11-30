import { pino, type Logger as Pino } from 'pino';
import { type LogFields, type Logger } from '../../application/ports/system.js';

/** Logs JSON estructurados con redacción de credenciales en cualquier campo conocido. */
export function createPino(level: string, pretty: boolean): Pino {
  return pino({
    level,
    base: { service: 'mcp-gateway' },
    redact: {
      paths: [
        'req.headers.authorization',
        'req.headers.cookie',
        '*.password',
        '*.client_secret',
        '*.refresh_token',
        '*.access_token',
        '*.code',
      ],
      censor: '[REDACTED]',
    },
    ...(pretty
      ? { transport: { target: 'pino-pretty', options: { colorize: true, singleLine: true } } }
      : {}),
  });
}

export class PinoLogger implements Logger {
  constructor(private readonly pino: Pino) {}

  debug(message: string, fields: LogFields = {}): void {
    this.pino.debug(fields, message);
  }
  info(message: string, fields: LogFields = {}): void {
    this.pino.info(fields, message);
  }
  warn(message: string, fields: LogFields = {}): void {
    this.pino.warn(fields, message);
  }
  error(message: string, fields: LogFields = {}): void {
    this.pino.error(fields, message);
  }
}
