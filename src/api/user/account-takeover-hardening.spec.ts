import {
  BadRequestException,
  GoneException,
  HttpException,
  HttpStatus,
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
import {
  TwoFactorAuthService,
  TFA_OTP_MAX_ATTEMPTS,
} from './two-factor-auth.service';
import { UserController } from './user.controller';
import { EventService } from '../../shared/event/event.service';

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
      service = new AuthFlowService(
        prisma,
        cache as any,
        configService as any,
        userService,
        eventService,
        {} as any,
        { validatePassword: jest.fn() } as any,
        {} as any,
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

  describe('2FA OTP (B5)', () => {
    let authFlowService: any;
    let service: TwoFactorAuthService;
    const future = () => new Date(Date.now() + 5 * 60 * 1000);

    beforeEach(() => {
      authFlowService = {
        findUserOtpEmailByUserId: jest.fn(),
        findUserOtpByUserId: jest.fn(),
        insertUserOtp: jest.fn(),
        updateUserOtp: jest.fn(),
        updateUserOtpAttempt: jest.fn(),
        reserveUserOtpAttempt: jest.fn(),
      };
      const prisma: any = {
        user: { findUnique: jest.fn().mockResolvedValue({ handle: 'victim' }) },
      };
      service = new TwoFactorAuthService(
        prisma,
        memoryCache() as any,
        configService as any,
        { postDirectBusMessage: jest.fn() } as any,
        {} as any,
        {} as any,
        authFlowService,
        {} as any,
      );
    });

    it('sendOtp keeps the failure count of a live code', async () => {
      authFlowService.findUserOtpEmailByUserId.mockResolvedValue({
        id: 7,
        email: 'victim@example.com',
        expireAt: future(),
        failCount: 2,
      });
      await service.sendOtpFor2fa('1001');
      expect(authFlowService.updateUserOtp.mock.calls[0][4]).toBe(2);
    });

    it('sendOtp resets the failure count once the old code expired', async () => {
      authFlowService.findUserOtpEmailByUserId.mockResolvedValue({
        id: 7,
        email: 'victim@example.com',
        expireAt: new Date(Date.now() - 1000),
        failCount: TFA_OTP_MAX_ATTEMPTS,
      });
      await service.sendOtpFor2fa('1001');
      expect(authFlowService.updateUserOtp.mock.calls[0][4]).toBe(0);
    });

    it('sendOtp refuses to re-arm a blocked live code', async () => {
      authFlowService.findUserOtpEmailByUserId.mockResolvedValue({
        id: 7,
        email: 'victim@example.com',
        expireAt: future(),
        failCount: TFA_OTP_MAX_ATTEMPTS,
      });
      const err = await service.sendOtpFor2fa('1001').catch((e) => e);
      expect(err).toBeInstanceOf(HttpException);
      expect(err.getStatus()).toBe(HttpStatus.TOO_MANY_REQUESTS);
      expect(authFlowService.updateUserOtp).not.toHaveBeenCalled();
    });

    const liveOtp = (failCount = 0) => ({
      id: 7,
      otp: '654321',
      expireAt: future(),
      resend: false,
      failCount,
    });

    it('checkOtp reports blocked when no attempt can be reserved', async () => {
      // the read saw 0 failures, but parallel requests used them up
      authFlowService.findUserOtpByUserId.mockResolvedValue(liveOtp(0));
      authFlowService.reserveUserOtpAttempt.mockResolvedValue(null);
      await expect(service.checkOtp(1001, '654321')).resolves.toEqual({
        verified: false,
        blocked: true,
      });
    });

    it('checkOtp verifies the right code and clears the counter', async () => {
      authFlowService.findUserOtpByUserId.mockResolvedValue(liveOtp(1));
      authFlowService.reserveUserOtpAttempt.mockResolvedValue(2);
      await expect(service.checkOtp(1001, '654321')).resolves.toEqual({
        verified: true,
      });
      expect(authFlowService.updateUserOtpAttempt).toHaveBeenCalledWith(7, 0);
    });

    it('checkOtp blocks on the last wrong attempt', async () => {
      authFlowService.findUserOtpByUserId.mockResolvedValue(
        liveOtp(TFA_OTP_MAX_ATTEMPTS - 1),
      );
      authFlowService.reserveUserOtpAttempt.mockResolvedValue(
        TFA_OTP_MAX_ATTEMPTS,
      );
      await expect(service.checkOtp(1001, '000000')).resolves.toEqual({
        verified: false,
        blocked: true,
      });
    });

    it('checkOtp returns a resend token on an earlier wrong attempt', async () => {
      authFlowService.findUserOtpByUserId.mockResolvedValue(liveOtp(0));
      authFlowService.reserveUserOtpAttempt.mockResolvedValue(1);
      const res = await service.checkOtp(1001, '000000');
      expect(res.verified).toBe(false);
      expect(res.blocked).toBeUndefined();
      expect(typeof res.resendToken).toBe('string');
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
