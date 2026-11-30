export interface Clock {
  now(): Date;
}

export interface IdGenerator {
  next(): string;
}

export type LogFields = Record<string, unknown>;

export interface Logger {
  debug(message: string, fields?: LogFields): void;
  info(message: string, fields?: LogFields): void;
  warn(message: string, fields?: LogFields): void;
  error(message: string, fields?: LogFields): void;
}

/** Comprobación de dependencias para `/readyz`. */
export interface HealthCheck {
  readonly name: string;
  check(): Promise<void>;
}
