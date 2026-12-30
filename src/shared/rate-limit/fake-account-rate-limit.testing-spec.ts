import type {
  AccountRateLimit,
  RateLimitResult,
} from './account-rate-limit.service';

/**
 * In-memory stand-in for AccountRateLimitService, for unit tests.
 * (The file name ends in `spec.ts` so it is excluded from the build.)
 */
export function fakeAccountRateLimit() {
  const counts = new Map<string, number>();
  const key = (rule: AccountRateLimit, id: string | number) =>
    `${rule.bucket}:${String(id)}`;
  return {
    counts,
    consume: jest.fn(
      (
        rule: AccountRateLimit,
        id: string | number,
      ): Promise<RateLimitResult> => {
        const count = (counts.get(key(rule, id)) ?? 0) + 1;
        counts.set(key(rule, id), count);
        return Promise.resolve({
          allowed: count <= rule.limit,
          count,
          retryAfterSeconds: rule.windowSeconds,
        });
      },
    ),
    peek: jest.fn(
      (
        rule: AccountRateLimit,
        id: string | number,
      ): Promise<RateLimitResult> => {
        const count = counts.get(key(rule, id)) ?? 0;
        return Promise.resolve({
          allowed: count < rule.limit,
          count,
          retryAfterSeconds: rule.windowSeconds,
        });
      },
    ),
  };
}
