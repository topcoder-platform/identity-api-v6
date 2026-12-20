import { AccountRateLimitService } from './account-rate-limit.service';

const rule = { bucket: 'test', limit: 2, windowSeconds: 60 };

/** Builds the service with a stubbed ioredis client. */
function withClient(client: Record<string, jest.Mock>) {
  const service = new AccountRateLimitService({ get: jest.fn() } as any);
  (service as any).client = client;
  return service;
}

describe('AccountRateLimitService', () => {
  it('allows events up to the limit and then refuses', async () => {
    let count = 0;
    const service = withClient({
      eval: jest.fn(() => Promise.resolve([++count, 59_500])),
    });
    await expect(service.consume(rule, 1001)).resolves.toMatchObject({
      allowed: true,
      count: 1,
    });
    await expect(service.consume(rule, 1001)).resolves.toMatchObject({
      allowed: true,
      count: 2,
    });
    await expect(service.consume(rule, 1001)).resolves.toEqual({
      allowed: false,
      count: 3,
      retryAfterSeconds: 60,
    });
  });

  it('uses one Redis key per bucket and account, with the window as TTL', async () => {
    const evalMock = jest.fn(() => Promise.resolve([1, 60_000]));
    const service = withClient({ eval: evalMock });
    await service.consume(rule, 'Bob');
    expect(evalMock).toHaveBeenCalledWith(
      expect.stringContaining('INCR'),
      1,
      'identity-api-v6:rate-limit:test:bob',
      '60000',
    );
  });

  it('peek reports a used-up budget without recording an event', async () => {
    const service = withClient({
      get: jest.fn(() => Promise.resolve('2')),
      pttl: jest.fn(() => Promise.resolve(30_000)),
      eval: jest.fn(),
    });
    await expect(service.peek(rule, 1001)).resolves.toEqual({
      allowed: false,
      count: 2,
      retryAfterSeconds: 30,
    });
    expect((service as any).client.eval).not.toHaveBeenCalled();
  });

  it('fails open when Redis is unavailable', async () => {
    const service = withClient({
      eval: jest.fn(() => Promise.reject(new Error('connection refused'))),
      get: jest.fn(() => Promise.reject(new Error('connection refused'))),
      pttl: jest.fn(() => Promise.reject(new Error('connection refused'))),
    });
    await expect(service.consume(rule, 1)).resolves.toMatchObject({
      allowed: true,
    });
    await expect(service.peek(rule, 1)).resolves.toMatchObject({
      allowed: true,
    });
  });
});
