import {
  BadRequestException,
  GoneException,
  ForbiddenException,
  Logger,
} from '@nestjs/common';
import { createHash } from 'node:crypto';
import { Decimal } from '@prisma/client/runtime/client';
import {
  AuthFlowService,
  PASSWORD_RESET_INVALID_TOKEN_MESSAGE,
  PASSWORD_RESET_MAX_ATTEMPTS,
  PASSWORD_RESET_TOKEN_LENGTH,
} from './auth-flow.service';
import { UserController } from './user.controller';
import { EventService } from '../../shared/event/event.service';
import { ACCOUNT_LIMITS } from '../../shared/rate-limit/account-rate-limit.service';
import { fakeAccountRateLimit } from '../../shared/rate-limit/fake-account-rate-limit.testing-spec';

/**
 * Regression tests for the account-takeover findings (B1-B5) in the
 * 2026-12-18 AI-agent security review.
 */

const sha256 = (v: string) => createHash('sha256').update(v).digest('hex');

/** Minimal Map-backed stand-in for cache-manager. */
function memoryCache() {
  const store = new Map<string, unknown>();
  return {
    store,
    get: jest.fn((k: string) => Promise.resolve(store.get(k))),
    set: jest.fn((k: string, v: unknown) => {
      store.set(k, v);
      return Promise.resolve();
    }),
    del: jest.fn((k: string) => {
      store.delete(k);
      return Promise.resolve();
    }),
  };
}

const configService = {
  get: jest.fn((key: string, def?: string) => {
    const values: Record<string, string> = {
      JWT_SECRET: 'test-secret',
      LEGACY_BLOWFISH_KEY: 'dGVzdC1ibG93ZmlzaC1rZXk=',
      AUTH_DOMAIN: 'topcoder-dev.com',
      APP_DOMAIN: 'topcoder-dev.com',
    };
    return values[key] ?? def;
  }),
};

const user = {
  user_id: new Decimal(1001),
  handle: 'victim',
  status: 'A',
  activation_code: '123456',
  user_sso_login: [],
  primaryEmail: { address: 'victim@example.com' },
};

describe('Account takeover hardening', () => {
  describe('password reset (B1, B3)', () => {
    let cache: ReturnType<typeof memoryCache>;
    let userService: any;
    let eventService: any;
    let prisma: any;
    let rateLimit: ReturnType<typeof fakeAccountRateLimit>;
    let service: AuthFlowService;
    const resetKey = 'ap:identity:reset-tokens::1001';

    beforeEach(() => {
      cache = memoryCache();
      userService = {
        findUserByEmailOrHandle: jest.fn().mockResolvedValue(user),
        encodePasswordLegacy: jest.fn().mockReturnValue('encoded'),
      };
      eventService = { postEnvelopedNotification: jest.fn() };
      prisma = { security_user: { update: jest.fn() } };
      rateLimit = fakeAccountRateLimit();
      service = new AuthFlowService(
        prisma,
        cache as any,
        configService as any,
        userService,
        eventService,
        {} as any,
        { validatePassword: jest.fn() } as any,
        {} as any,
        rateLimit as any,
      );
    });

    const issueToken = async (): Promise<string> => {
      await service.initiatePasswordReset('victim');
      const payload = eventService.postEnvelopedNotification.mock.calls[0][1];
      return payload.data.token;
    };

    const reset = (token: string) =>
      service.resetPassword({
        param: {
          handle: 'victim',
          credential: { resetToken: token, password: 'N3w-passw0rd!' },
        },
      } as any);

    it('issues a long token and caches only its hash', async () => {
      const token = await issueToken();
      expect(token).toHaveLength(PASSWORD_RESET_TOKEN_LENGTH);
      expect(token).toMatch(/^[A-Za-z0-9]+$/);
      expect(cache.store.get(resetKey)).toBe(sha256(token));
      expect([...cache.store.values()]).not.toContain(token);
    });

    it('does not reveal an already-issued token with a 409', async () => {
      await issueToken();
      await expect(service.initiatePasswordReset('victim')).resolves.toBe(
        undefined,
      );
      expect(eventService.postEnvelopedNotification).toHaveBeenCalledTimes(1);
    });

    it('replaces a legacy unhashed cache entry', async () => {
      cache.store.set(resetKey, 'aB3dE6');
      const token = await issueToken();
      expect(cache.store.get(resetKey)).toBe(sha256(token));
    });

    it('accepts the correct token once', async () => {
      const token = await issueToken();
      await expect(reset(token)).resolves.toBe(user);
      expect(prisma.security_user.update).toHaveBeenCalledTimes(1);
      await expect(reset(token)).rejects.toThrow(
        PASSWORD_RESET_INVALID_TOKEN_MESSAGE,
      );
    });

    it('uses one message for wrong, expired and unknown-user cases', async () => {
      await expect(reset('x'.repeat(32))).rejects.toThrow(
        PASSWORD_RESET_INVALID_TOKEN_MESSAGE,
      );
      await issueToken();
      await expect(reset('x'.repeat(32))).rejects.toThrow(
        PASSWORD_RESET_INVALID_TOKEN_MESSAGE,
      );
      userService.findUserByEmailOrHandle.mockResolvedValue(null);
      await expect(reset('x'.repeat(32))).rejects.toThrow(
        new BadRequestException(PASSWORD_RESET_INVALID_TOKEN_MESSAGE),
      );
    });

    it('invalidates the token after the attempt limit', async () => {
      const token = await issueToken();
      for (let i = 0; i < PASSWORD_RESET_MAX_ATTEMPTS; i++) {
        await expect(reset(`wrong-${i}`)).rejects.toThrow(BadRequestException);
      }
      // the real token no longer works either
      await expect(reset(token)).rejects.toThrow(
        PASSWORD_RESET_INVALID_TOKEN_MESSAGE,
      );
      expect(prisma.security_user.update).not.toHaveBeenCalled();
    });
  });

  describe('per-account limits', () => {
    let cache: ReturnType<typeof memoryCache>;
    let eventService: any;
    let prisma: any;
    let rateLimit: ReturnType<typeof fakeAccountRateLimit>;
    let service: AuthFlowService;
    const resetKey = 'ap:identity:reset-tokens::1001';

    beforeEach(() => {
      cache = memoryCache();
      eventService = { postEnvelopedNotification: jest.fn() };
      prisma = { security_user: { update: jest.fn() } };
      rateLimit = fakeAccountRateLimit();
      service = new AuthFlowService(
        prisma,
        cache as any,
        configService as any,
        {
          findUserByEmailOrHandle: jest.fn().mockResolvedValue(user),
          encodePasswordLegacy: jest.fn().mockReturnValue('encoded'),
        } as any,
        eventService,
        {} as any,
        { validatePassword: jest.fn() } as any,
        {} as any,
        rateLimit as any,
      );
    });

    const reset = (token: string) =>
      service.resetPassword({
        param: {
          handle: 'victim',
          credential: { resetToken: token, password: 'N3w-passw0rd!' },
        },
      } as any);

    it('stops sending reset emails after the daily limit, quietly', async () => {
      const limit = ACCOUNT_LIMITS.resetTokenIssue.limit;
      for (let i = 0; i < limit + 2; i++) {
        cache.store.delete(resetKey); // previous token expired or was used
        await expect(
          service.initiatePasswordReset('victim'),
        ).resolves.not.toThrow();
      }
      expect(eventService.postEnvelopedNotification).toHaveBeenCalledTimes(
        limit,
      );
    });

    it('caps wrong reset tokens per account across new tokens', async () => {
      const limit = ACCOUNT_LIMITS.resetTokenFailure.limit;
      let wrong = 0;
      while (wrong < limit) {
        cache.store.delete(resetKey);
        cache.store.delete('ap:identity:reset-token-attempts::1001');
        rateLimit.counts.delete('reset-token:1001'); // not testing issue limit
        await service.initiatePasswordReset('victim');
        for (let i = 0; i < 4 && wrong < limit; i++, wrong++) {
          await expect(reset(`wrong-${wrong}`)).rejects.toThrow(
            PASSWORD_RESET_INVALID_TOKEN_MESSAGE,
          );
        }
      }
      // a fresh, correct token is now refused too
      cache.store.delete(resetKey);
      rateLimit.counts.delete('reset-token:1001');
      eventService.postEnvelopedNotification.mockClear();
      await service.initiatePasswordReset('victim');
      const token =
        eventService.postEnvelopedNotification.mock.calls[0][1].data.token;
      await expect(reset(token)).rejects.toThrow(
        PASSWORD_RESET_INVALID_TOKEN_MESSAGE,
      );
      expect(prisma.security_user.update).not.toHaveBeenCalled();
    });
  });

  describe('identity 2FA login flow (retired; Auth0 handles 2FA)', () => {
    let twoFactorAuthService: any;
    let controller: UserController;

    beforeEach(() => {
      twoFactorAuthService = {
        updateUser2faStatus: jest.fn().mockResolvedValue({ mfaEnabled: false }),
      };
      controller = new UserController(
        {} as any,
        {} as any,
        {} as any,
        twoFactorAuthService,
        {} as any,
        {} as any,
        {} as any,
        {} as any,
      );
    });

    const reqAs = (authUser: Record<string, unknown>) =>
      ({ user: { roles: [], scopes: [], ...authUser } }) as any;

    it('sendOtp, resendOtpEmail and checkOtp return 410 Gone', () => {
      expect(() => controller.sendOtp()).toThrow(GoneException);
      expect(() => controller.resendOtpEmail()).toThrow(GoneException);
      expect(() => controller.checkOtp()).toThrow(GoneException);
    });

    it('a member cannot change their own MFA setting', async () => {
      await expect(
        controller.updateUser2faStatus(
          '1001',
          { param: { mfaEnabled: false } } as any,
          reqAs({ userId: '1001', isAdmin: false, isMachine: false }),
        ),
      ).rejects.toThrow(ForbiddenException);
      expect(twoFactorAuthService.updateUser2faStatus).not.toHaveBeenCalled();
    });

    it('a machine token cannot change MFA settings', async () => {
      await expect(
        controller.updateUser2faStatus(
          '1001',
          { param: { mfaEnabled: false } } as any,
          reqAs({ isAdmin: false, isMachine: true, scopes: ['all:user'] }),
        ),
      ).rejects.toThrow(ForbiddenException);
    });

    it('an admin can still change MFA settings', async () => {
      await controller.updateUser2faStatus(
        '1001',
        { param: { mfaEnabled: false } } as any,
        reqAs({ userId: '1', isAdmin: true, isMachine: false }),
      );
      expect(twoFactorAuthService.updateUser2faStatus).toHaveBeenCalled();
    });
  });

  describe('UserController public responses (B2, B3, B4)', () => {
    let userService: any;
    let authFlowService: any;
    let controller: UserController;
    const unverified = {
      ...user,
      status: 'U',
      first_name: 'Vic',
      last_name: 'Tim',
    };

    beforeEach(() => {
      userService = {
        resendEmail: jest.fn().mockResolvedValue(unverified),
        findUserById: jest.fn().mockResolvedValue(unverified),
      };
      authFlowService = {
        initiatePasswordReset: jest.fn().mockResolvedValue(unverified),
        resetPassword: jest.fn().mockResolvedValue(unverified),
        activateUser: jest.fn().mockResolvedValue(unverified),
      };
      controller = new UserController(
        userService,
        {} as any,
        authFlowService,
        {} as any,
        {} as any,
        {} as any,
        {} as any,
        {} as any,
      );
    });

    const reqAs = (authUser: Record<string, unknown>) =>
      ({ user: { roles: [], scopes: [], ...authUser } }) as any;

    it('resendEmail never returns the activation code', async () => {
      const res = await controller.resendEmail({ handle: 'victim' });
      expect(res.credential?.activationCode).toBeUndefined();
      expect(JSON.stringify(res)).not.toContain('123456');
    });

    it('resetPassword and activate never return the activation code', async () => {
      const reset = await controller.resetPassword({
        param: { handle: 'victim', credential: {} },
      } as any);
      expect(JSON.stringify(reset)).not.toContain('123456');
      const activated = await controller.activateUser({
        param: { userId: 1001 },
      } as any);
      expect(JSON.stringify(activated)).not.toContain('123456');
    });

    it('resetToken returns the same message for any account', async () => {
      const found = await controller.getResetToken('victim@example.com');
      authFlowService.initiatePasswordReset.mockResolvedValue(undefined);
      const missing = await controller.getResetToken('nobody@example.com');
      expect(found).toEqual(missing);
      expect(Object.keys(found)).toEqual(['message']);
    });

    it('findUserById hides the activation code from the member', async () => {
      const self = await controller.findUserById(
        '1001',
        reqAs({ userId: '1001', isAdmin: false, isMachine: false }),
      );
      expect(self.credential?.activationCode).toBeUndefined();
    });

    it('findUserById shows the activation code to admins', async () => {
      const admin = await controller.findUserById(
        '1001',
        reqAs({ userId: '1', isAdmin: true, isMachine: false }),
      );
      expect(admin.credential?.activationCode).toBe('123456');
    });

    it('oneTimeToken and the token-based email update are retired', () => {
      expect(() => controller.getOneTimeToken()).toThrow(GoneException);
      expect(() => controller.updateEmailWithOneTimeToken()).toThrow(
        GoneException,
      );
    });
  });
});

describe('EventService logging', () => {
  it('does not log the payload of enveloped notifications', async () => {
    const logSpy = jest.spyOn(Logger.prototype, 'log');
    const debugSpy = jest.spyOn(Logger.prototype, 'debug');
    const service = new EventService({} as any, {
      postEvent: jest.fn().mockResolvedValue(undefined),
    });
    await service.postEnvelopedNotification('userpasswordreset', {
      data: { token: 'live-reset-token', user: { activation_code: '123456' } },
    });
    const logged = [...logSpy.mock.calls, ...debugSpy.mock.calls]
      .map((c) => (typeof c[0] === 'string' ? c[0] : JSON.stringify(c[0])))
      .join('\n');
    expect(logged).toContain('userpasswordreset');
    expect(logged).not.toContain('live-reset-token');
    expect(logged).not.toContain('123456');
    logSpy.mockRestore();
    debugSpy.mockRestore();
  });
});
