import { GoneException, ForbiddenException, Logger } from '@nestjs/common';
import { Decimal } from '@prisma/client/runtime/client';
import { UserController } from './user.controller';
import { EventService } from '../../shared/event/event.service';

/**
 * Regression tests for the account-takeover findings (B1-B5) in the
 * 2026-12-18 AI-agent security review.
 */

const user = {
  user_id: new Decimal(1001),
  handle: 'victim',
  status: 'A',
  activation_code: '123456',
  user_sso_login: [],
  primaryEmail: { address: 'victim@example.com' },
};

describe('Account takeover hardening', () => {
  describe('identity password reset (retired; Auth0 handles resets)', () => {
    const controller = new UserController(
      {} as any,
      {} as any,
      {} as any,
      {} as any,
      {} as any,
      {} as any,
      {} as any,
      {} as any,
    );

    it('resetToken and resetPassword return 410 Gone', () => {
      expect(() => controller.getResetToken()).toThrow(GoneException);
      expect(() => controller.resetPassword()).toThrow(GoneException);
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

    it('activate never returns the activation code', async () => {
      const activated = await controller.activateUser({
        param: { userId: 1001 },
      } as any);
      expect(JSON.stringify(activated)).not.toContain('123456');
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
