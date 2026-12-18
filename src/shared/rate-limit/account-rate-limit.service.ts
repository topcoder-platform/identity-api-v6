import {
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import Redis from 'ioredis';
import {
  getRedisConnectionConfig,
  getRedisTlsOptions,
  getRedisUrl,
} from '../../config/redis.config';

/** Result of recording one event against a per-account limit. */
export interface RateLimitResult {
  /** true while the count is within the limit */
  allowed: boolean;
  /** events recorded in the current window, including this one */
  count: number;
  /** seconds until the window resets */
  retryAfterSeconds: number;
}

/** A fixed-window limit for one kind of event. */
export interface AccountRateLimit {
  /** short bucket name used in the Redis key, e.g. `reset-token` */
  bucket: string;
  /** events allowed per window */
  limit: number;
  /** window length in seconds */
  windowSeconds: number;
}

/** Per-account limits. Values are deliberately low: real users hit none of them. */
export const ACCOUNT_LIMITS = {
  /** password reset emails per account per day */
  resetTokenIssue: { bucket: 'reset-token', limit: 5, windowSeconds: 86400 },
  /** wrong reset tokens per account per day, across all issued tokens */
  resetTokenFailure: {
    bucket: 'reset-token-fail',
    limit: 10,
    windowSeconds: 86400,
  },
  /** legacy activation email resends per account per hour */
  resendActivationEmail: {
    bucket: 'resend-email',
    limit: 3,
    windowSeconds: 3600,
  },
  /** email-change ownership codes sent per account per hour */
  emailChangeOtpSend: {
    bucket: 'email-change-otp',
    limit: 5,
    windowSeconds: 3600,
  },
  /** wrong email-change codes per account per hour, across all codes */
  emailChangeOtpFailure: {
    bucket: 'email-change-otp-fail',
    limit: 10,
    windowSeconds: 3600,
  },
} satisfies Record<string, AccountRateLimit>;

const KEY_PREFIX = 'identity-api-v6:rate-limit';

// INCR and set the expiry in one step, so parallel requests cannot all read
// the same count, and a key never lives without a TTL.
const CONSUME_SCRIPT = `
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return { count, ttl }
`;

/**
 * Per-account fixed-window counters in Redis, shared by every task.
 *
 * These complement the per-IP WAF rules: an agent spread across many IPs
 * still hits the per-account limit. If Redis is unreachable the limiter fails
 * open (and logs), because the WAF still applies and login must keep working.
 */
@Injectable()
export class AccountRateLimitService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(AccountRateLimitService.name);
  private client?: Redis;

  constructor(private readonly configService: ConfigService) {}

  /**
   * Records one event for an account and reports whether it is within the limit.
   * @param rule the limit to apply
   * @param accountId user id (or other stable account key)
   * @returns the outcome; `allowed` is false once the limit is exceeded
   */
  async consume(
    rule: AccountRateLimit,
    accountId: string | number,
  ): Promise<RateLimitResult> {
    const key = this.key(rule, accountId);
    try {
      const [count, ttlMs] = (await this.redis().eval(
        CONSUME_SCRIPT,
        1,
        key,
        String(rule.windowSeconds * 1000),
      )) as [number, number];
      return {
        allowed: count <= rule.limit,
        count,
        retryAfterSeconds: Math.max(1, Math.ceil(ttlMs / 1000)),
      };
    } catch (error) {
      this.logger.error(
        `Rate limit check failed for ${rule.bucket}; allowing the request: ${(error as Error).message}`,
      );
      return { allowed: true, count: 0, retryAfterSeconds: 0 };
    }
  }

  /**
   * Reports whether an account is already over a limit, without recording an event.
   * @param rule the limit to check
   * @param accountId user id (or other stable account key)
   * @returns the outcome; `allowed` is false when the limit is used up
   */
  async peek(
    rule: AccountRateLimit,
    accountId: string | number,
  ): Promise<RateLimitResult> {
    const key = this.key(rule, accountId);
    try {
      const client = this.redis();
      const [raw, ttlMs] = await Promise.all([
        client.get(key),
        client.pttl(key),
      ]);
      const count = Number(raw ?? 0);
      return {
        allowed: count < rule.limit,
        count,
        retryAfterSeconds: ttlMs > 0 ? Math.ceil(ttlMs / 1000) : 0,
      };
    } catch (error) {
      this.logger.error(
        `Rate limit check failed for ${rule.bucket}; allowing the request: ${(error as Error).message}`,
      );
      return { allowed: true, count: 0, retryAfterSeconds: 0 };
    }
  }

  /** Connects at startup so the first requests are limited too. */
  onModuleInit(): void {
    try {
      this.redis();
    } catch (error) {
      this.logger.error(
        `Rate limit Redis is not configured: ${(error as Error).message}`,
      );
    }
  }

  async onModuleDestroy(): Promise<void> {
    if (this.client) {
      await this.client.quit().catch(() => undefined);
    }
  }

  private key(rule: AccountRateLimit, accountId: string | number): string {
    return `${KEY_PREFIX}:${rule.bucket}:${String(accountId).toLowerCase()}`;
  }

  private redis(): Redis {
    if (!this.client) {
      const url = getRedisUrl(getRedisConnectionConfig(this.configService));
      this.client = new Redis(url, {
        tls: getRedisTlsOptions(url),
        connectTimeout: 2000,
        commandTimeout: 1000,
        maxRetriesPerRequest: 1,
        enableOfflineQueue: false,
        lazyConnect: false,
      });
      this.client.on('error', () =>
        this.logger.error('Rate limit Redis connection error'),
      );
    }
    return this.client;
  }
}
