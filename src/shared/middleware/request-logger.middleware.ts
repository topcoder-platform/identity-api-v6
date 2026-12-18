import { Injectable, NestMiddleware, Logger } from '@nestjs/common';
import { Request, Response, NextFunction } from 'express';
import {
  sanitizeForLogging,
  sanitizeUrlForLogging,
} from '../util/log-sanitizer.util';

/**
 * Whether a URL is the health check endpoint.
 * @param url request URL
 * @returns true for `/v6/health`
 */
export function isHealthCheckUrl(url: string | undefined): boolean {
  return typeof url === 'string' && /^\/v6\/health\/?(\?|$)/.test(url);
}

@Injectable()
export class RequestLoggerMiddleware implements NestMiddleware {
  private readonly logger = new Logger('HTTP'); // Use 'HTTP' context for clarity

  use(req: Request, res: Response, next: NextFunction) {
    const { method, originalUrl, headers } = req;
    // Health checks run every 30 seconds per task; skip them to keep logs useful.
    if (isHealthCheckUrl(originalUrl)) {
      return next();
    }
    const loggedUrl = sanitizeUrlForLogging(originalUrl);
    const userAgent = headers['user-agent'] || '';
    // Log essential info at the beginning of the request
    this.logger.log(
      `---> ${method} ${loggedUrl} - User-Agent: ${userAgent} - IP: ${req.ip}`,
    );
    this.logger.debug(
      `---> Request Headers: ${JSON.stringify(sanitizeForLogging(headers))}`,
    );

    if (this.shouldLogCreateUserBody(method, originalUrl)) {
      this.logger.debug(
        `---> Request Body: ${JSON.stringify(sanitizeForLogging(req.body))}`,
      );
    }

    // Optionally log when the request finishes
    res.on('finish', () => {
      const { statusCode } = res;
      this.logger.log(
        `<--- ${method} ${loggedUrl} ${statusCode} - IP: ${req.ip}`,
      );
    });

    next();
  }

  private shouldLogCreateUserBody(
    method: string,
    originalUrl: string,
  ): boolean {
    const normalizedMethod = method.toUpperCase();
    if (normalizedMethod !== 'POST') {
      return false;
    }

    const pathOnly = originalUrl.split('?')[0];
    return /\/v6\/users\/?$/.test(pathOnly);
  }
}
