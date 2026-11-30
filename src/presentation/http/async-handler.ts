import { type NextFunction, type Request, type RequestHandler, type Response } from 'express';

/** Express 5 ya propaga promesas rechazadas, pero tiparlo explícito mantiene los handlers limpios. */
export const handle =
  (fn: (req: Request, res: Response, next: NextFunction) => Promise<void>): RequestHandler =>
  (req, res, next) => {
    fn(req, res, next).catch(next);
  };
