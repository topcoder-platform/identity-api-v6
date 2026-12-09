import {
  Injectable,
  Logger,
  OnModuleDestroy,
  UnauthorizedException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { getClaim } from 'tc-core-library-js';
import { createHash, randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import Redis, { RedisOptions } from 'ioredis';
import { ConfigurationService } from '../../config/configuration.service';
import { AuthorizationResponse } from '../../dto/authorization/authorization.dto';
import { CommonUtils } from '../../shared/util/common.utils';
import { getRedisTlsOptions, getRedisUrl } from '../../config/redis.config';

type IssueAuthorization = (
  current: AuthorizationResponse,
) => Promise<AuthorizationResponse>;

function fingerprint(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

@Injectable()
export class AuthDataStore implements OnModuleDestroy {
  private readonly storeConfig;

  private readonly store: DataStoreService;
  constructor(private readonly config: ConfigurationService) {
    this.storeConfig = this.config.getAuthStore();

    if (this.storeConfig.type === 'memory') {
      this.store = new InMemoryDataStore();
    } else if (this.storeConfig.type === 'redis') {
      this.store = new RedisDataStore(this.storeConfig);
    }
  }

  async put(auth: AuthorizationResponse): Promise<void> {
    await this.store.put(auth);
  }

  async get(token: string, target: string): Promise<AuthorizationResponse> {
    return await this.store.get(token, target);
  }

  renew(
    token: string,
    target: string,
    issue: IssueAuthorization,
  ): Promise<AuthorizationResponse> {
    return this.store.renew(token, target, issue);
  }

  async delete(token: string, target: string): Promise<void> {
    await this.store.delete(token, target);
  }

  async onModuleDestroy(): Promise<void> {
    if (
      this.store instanceof RedisDataStore ||
      this.store instanceof InMemoryDataStore
    ) {
      await this.store.onModuleDestroy();
    }
  }
}

/**
 * Define auth store base class
 */
abstract class DataStoreService {
  protected readonly logger = new Logger(DataStoreService.name);

  private readonly pending = new Map<string, Promise<AuthorizationResponse>>();

  renew(
    token: string,
    target: string,
    issue: IssueAuthorization,
  ): Promise<AuthorizationResponse> {
    const key = this.getKey(token, target) + ':' + fingerprint(token);
    const pending = this.pending.get(key);
    if (pending !== undefined) return pending;
    const result = this.renewCurrent(token, target, issue).finally(() =>
      this.pending.delete(key),
    );
    this.pending.set(key, result);
    return result;
  }

  protected abstract renewCurrent(
    token: string,
    target: string,
    issue: IssueAuthorization,
  ): Promise<AuthorizationResponse>;
  public abstract put(auth: AuthorizationResponse): Promise<void>;
  public abstract get(
    token: string,
    target: string,
  ): Promise<AuthorizationResponse | null>;
  public abstract delete(token: string, target: string): Promise<void>;

  protected getAuthKey(auth: AuthorizationResponse) {
    return this.getKey(auth.token, auth.target);
  }

  protected getKey(token: string, target: string | null | undefined): string {
    const userId = this.getUserId(token);
    return `ap:identity:authorization:${userId}:${target == null ? '' : target}`;
  }

  protected getUserId(token: string): string {
    try {
      const decoded = CommonUtils.parseJWTClaims(token);
      const userId = getClaim(decoded, 'userId');
      if (typeof userId !== 'string' && typeof userId !== 'number')
        throw new Error('Missing member ID');
      return String(userId);
    } catch (error) {
      this.logger.warn('Failed to extract user-id from JWT token.', error);
      throw new Error('Failed to extract user-id from JWT token.');
    }
  }
}

const MEMORY_TTL_MS = 90 * 24 * 60 * 60 * 1000;

/**
 * In memory auth store.
 */
export class InMemoryDataStore extends DataStoreService {
  private readonly store = new Map<
    string,
    { auth: AuthorizationResponse; expires: number }
  >();
  // Node timers cannot represent 90 days. Enforce expiry on read and periodically reclaim idle records.
  private readonly sweep = setInterval(() => {
    for (const [key, entry] of this.store) {
      if (entry.expires <= Date.now()) this.store.delete(key);
    }
  }, 3600000).unref();

  onModuleDestroy() {
    clearInterval(this.sweep);
  }

  protected async renewCurrent(
    token: string,
    target: string,
    issue: IssueAuthorization,
  ) {
    const current = await this.get(token, target);
    if (current?.token !== token)
      throw new UnauthorizedException('Invalid authorization session');
    const updated = await issue(current);
    const entry = this.store.get(this.getKey(token, target));
    if (entry?.auth.token !== token || entry.expires <= Date.now())
      throw new UnauthorizedException('Authorization session changed');
    await this.put(updated);
    return updated;
  }

  async put(auth: AuthorizationResponse | null | undefined): Promise<void> {
    if (auth == null) {
      return;
    }
    const key = this.getAuthKey(auth);
    this.store.set(key, { auth, expires: Date.now() + MEMORY_TTL_MS });
    return Promise.resolve();
  }

  get(token: string, target: string): Promise<AuthorizationResponse | null> {
    if (token == null || token.trim().length === 0) {
      return Promise.resolve(null);
    }
    const key = this.getKey(token, target);
    const entry = this.store.get(key);
    if (entry && entry.expires > Date.now()) return Promise.resolve(entry.auth);
    this.store.delete(key);
    return Promise.resolve(undefined);
  }

  async delete(token: string, target: string): Promise<void> {
    if (token == null || token.trim().length === 0) {
      return;
    }
    const key = this.getKey(token, target);
    this.logger.debug(`delete (${key})`);
    this.store.delete(key);
    return Promise.resolve();
  }
}

export class RedisDataStore
  extends DataStoreService
  implements OnModuleDestroy
{
  private redisClient: Redis;
  private readonly expirySeconds: number;
  private readonly redisOptions: RedisOptions;

  private readonly redisUrl: string;

  constructor(config) {
    super();
    this.redisUrl = getRedisUrl(config.spec);
    this.redisOptions = {
      tls: getRedisTlsOptions(this.redisUrl),
      connectTimeout: 5000,
      commandTimeout: 5000,
      maxRetriesPerRequest: 1,
    };
    this.expirySeconds = config.spec.expirySeconds;
  }

  private async getRedisClient() {
    if (!this.redisClient) {
      this.redisClient = new Redis(this.redisUrl, this.redisOptions);
      this.redisClient.on('error', () =>
        this.logger.error('Authorization Redis connection failed'),
      );
      // check connection
      try {
        await this.redisClient.ping();
      } catch {
        this.redisClient.disconnect();
        this.redisClient = null;
        this.logger.error('Cannot connect to authorization Redis');
        throw new Error("authDataStore can't connect to redis");
      }
    }
    return this.redisClient;
  }

  async onModuleDestroy() {
    try {
      if (this.redisClient) {
        await this.redisClient.quit();
      }
    } catch (error) {
      this.logger.debug('Error disconnecting redis.', error);
    }
  }

  protected async renewCurrent(
    token: string,
    target: string,
    issue: IssueAuthorization,
  ) {
    const redis = await this.getRedisClient();
    const key = this.getKey(token, target);
    const lock = key + ':renew';
    const owner = randomUUID();
    const replay = key + ':previous:' + fingerprint(token);
    // A second replica can reuse a just-completed exchange only for this exact
    // caller and while the replacement is still the current stored session.
    for (let attempt = 0; attempt < 40; attempt++) {
      const current = await this.get(token, target);
      if (!current)
        throw new UnauthorizedException('Invalid authorization session');
      if (current.token !== token) {
        if ((await redis.get(replay)) === fingerprint(current.token))
          return current;
        throw new UnauthorizedException('Invalid authorization session');
      }
      if (await redis.set(lock, owner, 'PX', 60_000, 'NX')) {
        try {
          const latest = await this.get(token, target);
          if (latest?.token !== token) continue;
          const updated = await issue(latest);
          const saved = await redis.eval(
            `local row = redis.call('get', KEYS[1])
             if not row or cjson.decode(row).token ~= ARGV[1] or redis.call('get', KEYS[2]) ~= ARGV[2] then return 0 end
             redis.call('setex', KEYS[1], ARGV[3], ARGV[4])
             redis.call('setex', KEYS[3], 10, ARGV[5])
             return 1`,
            3,
            key,
            lock,
            replay,
            token,
            owner,
            this.expirySeconds,
            JSON.stringify(updated),
            fingerprint(updated.token),
          );
          if (!saved)
            throw new ServiceUnavailableException(
              'Authorization session changed during renewal',
            );
          return updated;
        } finally {
          await redis.eval(
            "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) end return 0",
            1,
            lock,
            owner,
          );
        }
      }
      await delay(100);
    }
    throw new ServiceUnavailableException('Authorization renewal in progress');
  }

  async put(auth: AuthorizationResponse): Promise<void> {
    if (auth == null) {
      return;
    }
    const redis = await this.getRedisClient();
    const key = this.getAuthKey(auth);
    await redis.setex(key, this.expirySeconds, JSON.stringify(auth));
  }

  async get(
    token: string,
    target: string,
  ): Promise<AuthorizationResponse | null> {
    if (token == null || token.trim().length === 0) {
      return null;
    }
    const redis = await this.getRedisClient();
    const key = this.getKey(token, target);
    this.logger.debug(`Redis get (${key})`);
    const content = await redis.get(key);
    if (content == null) {
      return null;
    }
    return JSON.parse(content) as AuthorizationResponse;
  }

  async delete(token: string, target: string): Promise<void> {
    if (token == null || token.trim().length === 0) {
      return;
    }
    const redis = await this.getRedisClient();
    const key = this.getKey(token, target);
    this.logger.debug(`Redis delete (${key})`);
    await redis.del(key);
  }
}
