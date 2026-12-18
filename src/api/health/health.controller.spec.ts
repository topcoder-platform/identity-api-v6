import { ServiceUnavailableException } from '@nestjs/common';
import { HealthController } from './health.controller';
import { isHealthCheckUrl } from '../../shared/middleware/request-logger.middleware';

describe('HealthController', () => {
  it('returns ok when the database answers', async () => {
    const controller = new HealthController({
      $queryRaw: jest.fn().mockResolvedValue([{ '?column?': 1 }]),
    } as any);
    await expect(controller.check()).resolves.toEqual({ status: 'ok' });
  });

  it('returns 503 when the database fails', async () => {
    const controller = new HealthController({
      $queryRaw: jest.fn().mockRejectedValue(new Error('down')),
    } as any);
    await expect(controller.check()).rejects.toThrow(
      ServiceUnavailableException,
    );
  });

  it('recognises only the health URL for log skipping', () => {
    expect(isHealthCheckUrl('/v6/health')).toBe(true);
    expect(isHealthCheckUrl('/v6/health?x=1')).toBe(true);
    expect(isHealthCheckUrl('/v6/healthz')).toBe(false);
    expect(isHealthCheckUrl('/v6/users/validateHandle')).toBe(false);
  });
});
