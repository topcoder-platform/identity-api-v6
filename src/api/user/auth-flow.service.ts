import { verifySignedJwt } from 'tc-core-library-js';
import { Injectable, Inject, Logger } from '@nestjs/common';
import { PRISMA_CLIENT } from '../../shared/prisma/prisma.module';
import { Prisma, PrismaClient } from '@prisma/client';
import { Cache } from 'cache-manager'; // Import Cache type
import { CACHE_MANAGER } from '@nestjs/cache-manager';
import { ConfigService } from '@nestjs/config';
import * as jwt from 'jsonwebtoken';
import { UserService } from './user.service';
import { EventService } from '../../shared/event/event.service';
import { RoleService } from '../role/role.service';
import { ActivateUserBodyDto, UserOtpDto } from '../../dto/user/user.dto';
import {
  BadRequestException,
  ForbiddenException,
  GoneException,
  InternalServerErrorException,
  NotFoundException,
  UnauthorizedException,
  ConflictException,
  HttpException,
  HttpStatus,
} from '@nestjs/common';
import {
  ACTIVATION_MODE,
  ACTIVATION_LIFETIME_MS,
  MAX_CODE_ATTEMPTS,
  newActivationCode,
  recentActivationEvents,
  nextActivationSend,
  activationAttemptRetry,
} from './activation-code';
import { Constants } from '../../core/constant/constants';
import { MemberStatus } from '../../dto/member/member.status.enum';
import { MemberPrismaService } from '../../shared/member-prisma/member-prisma.service';
import { MemberStatus as MemberDbStatus } from '../../../prisma/member/generated/member';
import { ValidationService } from './validation.service';

const OTP_ACTIVATION_JWT_AUDIENCE = 'emailactivation';

@Injectable()
export class AuthFlowService {
  private readonly logger = new Logger(AuthFlowService.name);
  private readonly jwtSecret: string;
  private readonly activationResendExpirySeconds: number;
  private readonly legacyBlowfishKey: string; // For legacy password decryption

  constructor(
    @Inject(PRISMA_CLIENT)
    private readonly prismaClient: PrismaClient,
    @Inject(CACHE_MANAGER)
    private readonly cacheManager: Cache,
    private readonly configService: ConfigService,
    private readonly userService: UserService,
    private readonly eventService: EventService,
    private readonly roleService: RoleService,
    private readonly validationService: ValidationService,
    private readonly memberPrisma: MemberPrismaService,
  ) {
    this.jwtSecret = this.configService.get<string>('JWT_SECRET')!;
    this.activationResendExpirySeconds = 1 * 60 * 60; // Example: 1 hour
    this.legacyBlowfishKey = this.configService.get<string>(
      'LEGACY_BLOWFISH_KEY',
    )!;

    if (!this.jwtSecret) {
      // Secret for internal tokens is crucial
      throw new Error('JWT_SECRET environment variable not set');
    }
    if (!this.legacyBlowfishKey) {
      throw new Error('LEGACY_BLOWFISH_KEY environment variable not set');
    }
  }

  private verifyActivationProof(userId: number, token: string) {
    try {
      verifySignedJwt(token, this.jwtSecret, {
        audience: OTP_ACTIVATION_JWT_AUDIENCE,
        userId,
      });
    } catch (error) {
      if (
        error instanceof jwt.TokenExpiredError ||
        error.name === 'TokenExpiredError'
      ) {
        throw new GoneException(
          'Your activation session expired. Sign in again.',
        );
      }
      throw new ForbiddenException('Invalid or expired resend token.');
    }
  }

  // Lock the account even when its activation row is missing. Resend, wrong
  // attempts and successful activation must all observe the same generation.
  private async lockUnverifiedUser(
    tx: Prisma.TransactionClient,
    userId: number,
  ) {
    const [user] = await tx.$queryRaw<{ status: string }[]>`
      SELECT status FROM identity."user" WHERE user_id = ${userId} FOR UPDATE`;
    if (!user) throw new NotFoundException('User does not exist');
    if (user.status === MemberStatus.ACTIVE)
      throw new BadRequestException('User has been activated');
    if (user.status !== MemberStatus.UNVERIFIED)
      throw new ForbiddenException('Account is deactivated');
  }

  private async activationEmail(tx: Prisma.TransactionClient, userId: number) {
    const email = await tx.email.findFirst({
      where: {
        user_id: userId,
        primary_ind: Constants.primaryEmailFlag,
        email_type_id: Constants.standardEmailType,
      },
      select: { email_id: true, address: true },
    });
    if (!email?.address)
      throw new InternalServerErrorException(
        'Primary email not found for the user.',
      );
    return email;
  }

  private rateLimit(until: Date) {
    return new HttpException(
      {
        message: `Please try again after ${until.toISOString()}.`,
        retryAt: until.toISOString(),
      },
      HttpStatus.TOO_MANY_REQUESTS,
    );
  }

  /** Verifies the audience- and user-bound resend proof through tc-core, then activates the supplied user; throws on invalid proof/OTP. */
  async activateUser(activateDto: ActivateUserBodyDto): Promise<any> {
    const { userId, otp, resendToken } = activateDto.param;
    this.logger.log(`Attempting to activate user ID: ${userId} with OTP`);

    if (!userId || !otp || !resendToken) {
      throw new BadRequestException(
        'User ID, OTP, and resend token are required for activation.',
      );
    }

    this.verifyActivationProof(userId, resendToken);

    let primaryEmailAddress: string;
    try {
      const outcome = await this.prismaClient.$transaction(async (tx) => {
        await this.lockUnverifiedUser(tx, userId);
        const code = await tx.user_otp_email.findUnique({
          where: { user_id_mode: { user_id: userId, mode: ACTIVATION_MODE } },
        });
        if (!code) throw new NotFoundException('No activation code found');
        const now = new Date();
        const retryAt = activationAttemptRetry(code.activation_failures, now);
        if (retryAt) throw this.rateLimit(retryAt);
        if (code.expire_at <= now)
          throw new BadRequestException('Activation code expired');
        if (code.fail_count >= MAX_CODE_ATTEMPTS)
          throw new BadRequestException('Too many attempts');
        if (code.otp !== otp) {
          const failures = [
            ...recentActivationEvents(code.activation_failures, now),
            now,
          ];
          await tx.user_otp_email.update({
            where: { id: code.id },
            data: {
              fail_count: { increment: 1 },
              activation_failures: failures,
            },
          });
          // Return the error so the transaction commits the failed attempt.
          const retry = activationAttemptRetry(failures, now);
          return {
            error: retry
              ? this.rateLimit(retry)
              : new BadRequestException(
                  code.fail_count + 1 >= MAX_CODE_ATTEMPTS
                    ? 'Too many attempts'
                    : 'Wrong activation code',
                ),
          };
        }
        const email = await this.activationEmail(tx, userId);
        if (
          code.delivery_recipient &&
          code.delivery_recipient !== email.address
        ) {
          throw new BadRequestException('Request a new activation code');
        }
        await tx.email.update({
          where: {
            email_id: email.email_id,
            address: email.address,
            primary_ind: Constants.primaryEmailFlag,
          },
          data: { status_id: Constants.verifiedEmailStatus, modify_date: now },
        });
        await tx.user.update({
          where: { user_id: userId },
          data: { status: MemberStatus.ACTIVE, modify_date: now },
        });
        await tx.user_otp_email.delete({ where: { id: code.id } });
        return { address: email.address };
      });
      if (outcome.error) throw outcome.error;
      primaryEmailAddress = outcome.address;

      // Update members.member status to ACTIVE
      try {
        await this.memberPrisma.member.update({
          where: { userId: Number(userId) },
          data: {
            status: MemberDbStatus.ACTIVE,
          },
        });
        this.logger.log(
          `Updated members.member for user ${userId}: status ACTIVE`,
        );
      } catch (err) {
        this.logger.error(
          `Failed to update members.member for user ${userId}: ${err.message}`,
          err.stack,
        );
        // Intentionally not throwing to avoid failing the main identity update
      }
    } catch (dbError) {
      if (dbError instanceof HttpException) throw dbError;
      this.logger.error(
        `Database error during activation for user ID ${userId}: ${dbError.message}`,
        dbError.stack,
      );
      throw new InternalServerErrorException(
        'Failed to activate user due to a database error.',
      );
    }

    try {
      const user = await this.userService.findUserById(userId);
      // Use postEnvelopedNotification for standard events
      // whole user details sent not just userId
      await this.eventService.postEnvelopedNotification(
        'event.user.activated',
        {
          user: user,
        },
      );
      this.logger.log(`Published 'event.user.activated' event for ${userId}`);

      await this.userService.notifyWelcome(userId, primaryEmailAddress);

      // assign a default user role
      await this.userService.assignDefaultUserRole(userId);
    } catch (error) {
      this.logger.error(
        `Error tryting to publish events for user activation ${userId} or assigning default user role: ${error.message}`,
        error.stack,
      );
    }

    this.logger.log(`User ${userId} activated successfully.`);
    const activatedUser = await this.prismaClient.user.findUnique({
      where: { user_id: userId },
    });
    return activatedUser;
  }

  /**
   * Resend activation email.
   * @param resendDto Resend DTO request
   * @returns resulting message
   */
  async requestResendActivation({
    userId,
    resendToken,
  }: UserOtpDto): Promise<{ message: string; nextResendAt: string }> {
    if (!userId || !resendToken)
      throw new BadRequestException('User ID and resend token are required.');
    this.verifyActivationProof(userId, resendToken);
    return this.prismaClient.$transaction(async (tx) => {
      await this.lockUnverifiedUser(tx, userId);
      const where = {
        user_id_mode: { user_id: userId, mode: ACTIVATION_MODE },
      };
      const code = await tx.user_otp_email.findUnique({ where });
      const now = new Date();
      const sends = recentActivationEvents(code?.activation_sends || [], now);
      const failures = recentActivationEvents(
        code?.activation_failures || [],
        now,
      );
      const retryAt = nextActivationSend(sends, failures, now);
      if (retryAt) throw this.rateLimit(retryAt);
      const email = await this.activationEmail(tx, userId);
      sends.push(now);
      const replacement = {
        otp: newActivationCode(code?.otp),
        expire_at: new Date(now.getTime() + ACTIVATION_LIFETIME_MS),
        fail_count: 0,
        resend: true,
        activation_sends: sends,
        activation_failures: failures,
        delivery_due_at: now,
        delivery_recipient: email.address,
      };
      await tx.user_otp_email.upsert({
        where,
        create: { ...where.user_id_mode, ...replacement },
        update: replacement,
      });
      return {
        message: 'SUCCESS',
        nextResendAt: nextActivationSend(sends, failures, now).toISOString(),
      };
    });
  }

  private async findUserIdByLoginEmail(
    address: string,
    primaryOnly: boolean,
  ): Promise<number | null> {
    const primaryFilter = primaryOnly
      ? Prisma.sql`AND primary_ind = ${Constants.primaryEmailFlag}`
      : Prisma.empty;
    const [email] = await this.prismaClient.$queryRaw<
      { user_id: Prisma.Decimal }[]
    >`
      SELECT user_id FROM identity.email
      WHERE lower(address) = lower(${address})
        AND user_id IS NOT NULL
        ${primaryFilter}
      LIMIT 1
    `;
    return email ? email.user_id.toNumber() : null;
  }

  /**
   * Authenticates a user with handle/email and password, mimicking legacy Java logic.
   * Expected to be called by Auth0 Custom Database script.
   * Returns a user profile object suitable for Auth0.
   */
  async authenticateForAuth0(
    handleOrEmail: string,
    passwordPlain: string,
  ): Promise<any> {
    this.logger.log(
      `Auth0 Custom DB: Authenticating user: ${handleOrEmail} (Legacy Flow)`,
    );
    const isEmail = handleOrEmail.includes('@');

    // Simplified User type definition remains the same
    type UserForAuth0 = Prisma.userGetPayload<{
      select: {
        user_id: true;
        handle: true;
        status: true;
        // Password is NOT selected from user table anymore
        first_name: true;
        last_name: true;
        create_date: true;
        modify_date: true;
        last_login: true;
        user_2fa: true; // Keep 2FA info
        reg_source: true;
        utm_source: true;
        utm_medium: true;
        utm_campaign: true;
        activation_code: true;
      };
    }>;

    let userRecord: UserForAuth0 | null = null;
    let userId: number | null = null;
    let userHandle: string | null = null; // Store handle separately

    // 1. Find User Record (without password)
    if (isEmail) {
      userId = await this.findUserIdByLoginEmail(handleOrEmail, true);
      if (userId !== null) {
        userRecord = await this.prismaClient.user.findUnique({
          where: { user_id: userId },
          select: {
            user_id: true,
            handle: true, // Need handle to query security_user
            status: true,
            first_name: true,
            last_name: true,
            create_date: true,
            modify_date: true,
            last_login: true,
            user_2fa: true,
            reg_source: true,
            utm_source: true,
            utm_medium: true,
            utm_campaign: true,
            activation_code: true,
          },
        });
        if (userRecord) {
          userHandle = userRecord.handle;
        }
      }
    } else {
      // Find user by handle
      userRecord = await this.prismaClient.user.findFirst({
        where: { handle_lower: handleOrEmail.toLowerCase() },
        select: {
          user_id: true,
          handle: true, // Need handle
          status: true,
          first_name: true,
          last_name: true,
          create_date: true,
          modify_date: true,
          last_login: true,
          user_2fa: true,
          reg_source: true,
          utm_source: true,
          utm_medium: true,
          utm_campaign: true,
          activation_code: true,
        },
      });
      if (userRecord) {
        userId = userRecord.user_id.toNumber();
        userHandle = userRecord.handle;
      }
    }

    // Fetch primary email separately (as before)
    let primaryEmail: string | undefined;
    let emailVerified: boolean = false;
    if (userId) {
      const primaryEmailRecord = await this.prismaClient.email.findFirst({
        where: { user_id: userId, primary_ind: Constants.primaryEmailFlag },
        select: { address: true, status_id: true },
      });
      if (primaryEmailRecord) {
        primaryEmail = primaryEmailRecord.address;
        emailVerified =
          primaryEmailRecord.status_id.toNumber() ===
          Constants.verifiedEmailStatus;
      }
    }

    if (!userRecord || !userId || !userHandle) {
      // Check all necessary identifiers
      this.logger.warn(`Auth0 Custom DB: User not found for ${handleOrEmail}`);
      throw new UnauthorizedException('Invalid credentials.');
    }

    if (
      userRecord.status != MemberStatus.ACTIVE &&
      userRecord.status != MemberStatus.UNVERIFIED
    ) {
      this.logger.warn(
        `Auth0 Custom DB: Account for ${handleOrEmail} (ID: ${userId}) is deactivated (status: ${userRecord.status}).`,
      );
      throw new UnauthorizedException('Account is deactivated.');
    }
    // 2. Fetch Encrypted Password from security_user using the handle
    const securityUserRecord = await this.prismaClient.security_user.findUnique(
      {
        where: { user_id: userHandle }, // Java logic uses handle as security_user.user_id
        select: { password: true },
      },
    );

    if (!securityUserRecord || !securityUserRecord.password) {
      this.logger.error(
        `Auth0 Custom DB: Security record or password not found for user handle ${userHandle} (ID: ${userId})`,
      );
      // This covers the case where the user exists but the password wasn't stored correctly in security_user
      throw new UnauthorizedException('Invalid credentials.'); // Or InternalServerErrorException if this state shouldn't happen
    }

    // Log the encrypted password before attempting decryption
    this.logger.debug(
      `[AuthFlow Auth0] Encrypted password for handle ${userHandle} from DB: ${securityUserRecord.password}`,
    );

    // Verify Password
    const passwordsMatching = this.userService.verifyLegacyPassword(
      passwordPlain,
      securityUserRecord.password,
    );

    // Compare Passwords
    if (!passwordsMatching) {
      this.logger.warn(
        `Auth0 Custom DB: Password mismatch for ${userHandle} (ID: ${userId})`,
      );
      throw new UnauthorizedException('Invalid credentials.');
    }

    if (userRecord.status !== MemberStatus.ACTIVE || !emailVerified) {
      throw new ForbiddenException({
        code: 'EMAIL_VERIFICATION_REQUIRED',
        message: 'Activate your account before logging in.',
      });
    }

    // Password matches, proceed with profile generation
    this.logger.log(
      `Auth0 Custom DB: Password validated for ${userHandle} (ID: ${userId})`,
    );

    // Fetch roles (as before)
    const roles = await this.roleService.findAll(userId);

    // Construct the profile object for Auth0 (same structure as before)
    const auth0Profile = {
      id: userId.toString(),
      email: primaryEmail?.toLowerCase(),
      emailActive: emailVerified,
      firstName: userRecord.first_name || '' || undefined,
      lastName: userRecord.last_name || '' || undefined,
      handle: userHandle,
      roles: roles,
      status: userRecord.status,
      mfaEnabled: userRecord.user_2fa?.mfa_enabled ?? false,
      diceEnabled: userRecord.user_2fa?.dice_enabled ?? false,
      last_login: userRecord.last_login?.toISOString(),
      createdAt: userRecord.create_date?.toISOString(),
      modifiedAt: userRecord.modify_date?.toISOString(),
      regSource: userRecord.reg_source,
      utmSource: userRecord.utm_source,
      utmMedium: userRecord.utm_medium,
      utmCampaign: userRecord.utm_campaign,
      active: userRecord.status == MemberStatus.ACTIVE,
      country: null, // FIXME where to map
      profile: null,
      profiles: null,
      credential: {
        activationCode: userRecord.activation_code,
        resetToken: null,
        resendToken: null,
        activationBlocked: null,
        canResend: null,
        hasPassword: true, // at this point, we are sure user has password (and been validated)
      },
    };

    this.logger.log(
      `Auth0 Custom DB: Authentication successful for ${userHandle} (ID: ${userId})`,
    );
    return auth0Profile;
  }

  async getUserProfileForAuth0(handleOrEmail: string): Promise<any> {
    this.logger.log(`Auth0 Roles: Getting profile for ${handleOrEmail}`);
    if (!handleOrEmail) {
      throw new BadRequestException('Handle or email is required.');
    }

    const isEmail = handleOrEmail.includes('@');
    let user: Prisma.userGetPayload<{
      select: {
        user_id: true;
        handle: true;
        status: true;
        first_name: true;
        last_name: true;
        reg_source: true;
        last_login: true;
        user_2fa: true; // Keep 2FA info
        utm_source: true;
        utm_medium: true;
        utm_campaign: true;
        create_date: true;
        modify_date: true;
        activation_code: true;
      };
    }> | null = null;
    let userIdNumber: number | null = null;

    if (isEmail) {
      userIdNumber = await this.findUserIdByLoginEmail(handleOrEmail, false);
      if (userIdNumber !== null) {
        user = await this.prismaClient.user.findUnique({
          where: { user_id: userIdNumber },
          select: {
            user_id: true,
            handle: true,
            status: true,
            first_name: true,
            last_name: true,
            reg_source: true,
            last_login: true,
            user_2fa: true,
            utm_source: true,
            utm_medium: true,
            utm_campaign: true,
            create_date: true,
            modify_date: true,
            activation_code: true,
          },
        });
      }
    } else {
      // Find user by handle
      user = await this.prismaClient.user.findFirst({
        where: { handle_lower: handleOrEmail.toLowerCase() },
        select: {
          user_id: true,
          handle: true,
          status: true,
          first_name: true,
          last_name: true,
          reg_source: true,
          last_login: true,
          user_2fa: true,
          utm_source: true,
          utm_medium: true,
          utm_campaign: true,
          create_date: true,
          modify_date: true,
          activation_code: true,
        },
      });
      if (user) {
        userIdNumber = user.user_id.toNumber();
      }
    }

    if (!user || userIdNumber === null) {
      // Check both user and userIdNumber
      this.logger.warn(`Auth0 Roles: User ${handleOrEmail} not found.`);
      throw new NotFoundException('User not found.');
    }

    // Fetch roles and primary email separately using userIdNumber
    const roles = await this.roleService.findAll(userIdNumber);
    const primaryEmailRecord = await this.prismaClient.email.findFirst({
      where: { user_id: userIdNumber, primary_ind: Constants.primaryEmailFlag },
      select: { address: true, status_id: true },
    });
    const primaryEmail = primaryEmailRecord?.address;
    const emailVerified =
      primaryEmailRecord?.status_id?.toNumber() ===
      Constants.verifiedEmailStatus;

    // check credentials
    const securityUserRecord = await this.prismaClient.security_user.findUnique(
      {
        where: { user_id: user.handle }, // Java logic uses handle as security_user.user_id
        select: { password: true },
      },
    );

    // reg source, similar to java code, set directly with ssoToken
    const token =
      user.status === MemberStatus.ACTIVE && emailVerified
        ? await this.userService.generateSSOToken(userIdNumber)
        : null;

    const response: any = {
      id: user.user_id.toString(),
      handle: user.handle,
      firstName: user.first_name,
      lastName: user.last_name,
      email: primaryEmail,
      roles: roles, // return as full role objects
      emailActive: emailVerified, // Use status from email table
      status: user.status,
      regSource: token,
      mfaEnabled: user.user_2fa?.mfa_enabled ?? false,
      diceEnabled: user.user_2fa?.dice_enabled ?? false,
      last_login: user.last_login?.toISOString(),
      createdAt: user.create_date?.toISOString(),
      modifiedAt: user.modify_date?.toISOString(),
      utmSource: user.utm_source,
      utmMedium: user.utm_medium,
      utmCampaign: user.utm_campaign,
      active: user.status == MemberStatus.ACTIVE,
      country: '', // FIXME where to map
      profile: null,
      profiles: null,
      credential: {
        activationCode: user.activation_code,
        resetToken: null, // not used here
        resendToken: null, // default, if status 'U', gets updated below
        activationBlocked: null,
        canResend: null, // default, if status 'U', gets updated below
        hasPassword:
          securityUserRecord && securityUserRecord.password ? true : false,
      },
    };

    if (user.status == MemberStatus.UNVERIFIED) {
      const activation = await this.prismaClient.user_otp_email.findUnique({
        where: {
          user_id_mode: { user_id: user.user_id, mode: ACTIVATION_MODE },
        },
        select: {
          fail_count: true,
          expire_at: true,
          delivery_recipient: true,
          activation_sends: true,
          activation_failures: true,
        },
      });
      const now = new Date();
      let state = 'valid';
      if (
        !activation ||
        activation.fail_count >= MAX_CODE_ATTEMPTS ||
        (activation.delivery_recipient &&
          activation.delivery_recipient !== primaryEmail)
      ) {
        state = 'replacement_required';
      } else if (activation.expire_at <= now) {
        state = 'expired';
      }
      response.credential.activationCodeState = state;
      response.credential.canResend = true;
      response.credential.nextResendAt = nextActivationSend(
        activation?.activation_sends || [],
        activation?.activation_failures || [],
        now,
      )?.toISOString();
      // set resend token. similar to java code, line 874 of UserResource.java
      const payload = {
        sub: user.user_id.toString(),
        userId: user.user_id.toString(),
        aud: OTP_ACTIVATION_JWT_AUDIENCE,
      };
      response.credential.resendToken = jwt.sign(payload, this.jwtSecret, {
        expiresIn: `${this.activationResendExpirySeconds}s`,
      });
      this.logger.log(
        `Auth0 Roles: User ${user.handle} is unverified. Added credential details.`,
      );
    }

    this.logger.log(`Auth0 Roles: Profile retrieved for ${user.handle}.`);
    return response;
  }

  async changePasswordFromAuth0(
    email: string,
    newPasswordPlain: string,
  ): Promise<{ message: string }> {
    this.logger.log(
      `Auth0 Action: Change password request for email: ${email}`,
    );
    if (!email || !newPasswordPlain) {
      throw new BadRequestException('Email and new password are required.');
    }

    this.validationService.validatePassword(newPasswordPlain);

    const user = await this.userService.findUserByEmail(email); // Ensure this finds by primary email effectively
    if (!user) {
      this.logger.warn(
        `Auth0 Action: User with email ${email} not found for password change.`,
      );
      throw new NotFoundException('User not found.');
    }

    // Check if SSO user (Java UserResource.changePassword did this)
    if (user.user_sso_login && user.user_sso_login.length > 0) {
      this.logger.warn(
        `Auth0 Action: Attempt to change password for SSO user ${user.handle}. Denied.`,
      );
      throw new ForbiddenException(
        'Password change is not allowed for SSO-linked accounts.',
      );
    }

    // Encrypt the new password using the legacy Blowfish method from UserService
    const legacyEncodedPassword =
      this.userService.encodePasswordLegacy(newPasswordPlain);
    this.logger.debug(
      `Auth0 Action: New password encoded using legacy method for user ${user.handle}.`,
    );

    // Update the password in the security_user table using the user's handle
    await this.prismaClient.security_user.update({
      where: { user_id: user.handle }, // Find security_user record by handle
      data: { password: legacyEncodedPassword },
    });

    // Also update the modify_date on the main user record
    await this.prismaClient.user.update({
      where: { user_id: user.user_id.toNumber() },
      data: { modify_date: new Date() },
    });

    this.logger.log(
      `Auth0 Action: Password successfully changed for user ${user.handle}.`,
    );
    return { message: 'Password changed successfully.' };
  }

  /**
   * Insert User OTP similar to java.
   * @param userId User Id
   * @param mode Mode. If otpActivationMode or otp2faMode
   * @param otp The OTP
   * @param resend If allowed to resend
   * @param failCount Failure counts
   * @param expireAt Expires at
   */
  async insertUserOtp(
    userId: number,
    mode: number,
    otp: string,
    resend: boolean,
    failCount: number,
    expireAt: Date,
  ): Promise<void> {
    try {
      await this.prismaClient.user_otp_email.create({
        data: {
          user_id: userId,
          mode: mode,
          otp: otp,
          resend: resend,
          fail_count: failCount,
          expire_at: expireAt,
        },
      });
    } catch (error) {
      if (error.code === Constants.prismaUniqueConflictcode) {
        this.logger.warn(
          `Attempt to create otp for user ${userId} which already exists in mode ${mode}.`,
        );
        throw new ConflictException(
          `OTP email already exist for user ${userId} in mode ${mode}.`,
        );
      } else {
        this.logger.error(
          `Failed to create otp for user ${userId} in mode ${mode}: ${error.message}`,
          error.stack,
        );
        throw error;
      }
    }
  }

  /**
   * Updates user otp.
   * @param id The row id
   * @param userId User id
   * @param otp The new otp
   * @param resend New value for resend
   * @param failCount New value for fail count
   * @param expireAt New expires at
   */
  async updateUserOtp(
    id: number,
    userId: number,
    otp: string,
    resend: boolean,
    failCount: number,
    expireAt: Date,
  ): Promise<void> {
    try {
      await this.prismaClient.user_otp_email.update({
        where: { id: id },
        data: {
          otp: otp,
          user_id: userId,
          resend: resend,
          fail_count: failCount,
          expire_at: expireAt,
        },
      });
    } catch (error) {
      this.logger.error(
        `Failed to update otp for id ${id}: ${error.message}`,
        error.stack,
      );
      throw error;
    }
  }

  /**
   * Find User OTP Email by user ID and mode.  Primary email is required for user.  OTP email may not exist.
   * @param userId User ID
   * @param mode Mode to look for
   * @returns user details with otp email if exists
   * @throws NotFoundException when user not found or does not have primary email
   * @throws InternalServerErrorException when other errors occur
   */
  async findUserOtpEmailByUserId(
    userId: number,
    mode: number,
  ): Promise<UserOtpDto | null> {
    try {
      // like in UserDAO.findUserOtpEmailByUserId(), we want to ensure user exists with primary email
      const user = await this.prismaClient.user.findFirst({
        where: {
          user_id: userId,
          emails: {
            some: {
              email_type_id: Constants.standardEmailType,
              primary_ind: Constants.primaryEmailFlag,
            },
          },
        },
        select: {
          user_id: true,
          handle: true,
          status: true,
          emails: {
            select: {
              address: true,
            },
          },
        },
      });

      if (!user) {
        throw new NotFoundException('User does not exist');
      }

      // get user_otp_email if it exists, we won't error out if it does not exist
      const userOtpEmail = await this.prismaClient.user_otp_email.findFirst({
        where: {
          user_id: userId,
          mode: mode,
        },
        select: {
          id: true,
          otp: true,
          expire_at: true,
          resend: true,
          fail_count: true,
        },
      });

      // verify if there is user otp from db
      return {
        id: userOtpEmail?.id,
        userId: Number(user.user_id.toString()),
        handle: user.handle,
        status: user.status,
        email:
          Array.isArray(user.emails) && user.emails.length > 0
            ? user.emails[0].address
            : null,
        otp: userOtpEmail?.otp,
        expireAt: userOtpEmail?.expire_at,
        resend: userOtpEmail?.resend,
        failCount: userOtpEmail?.fail_count,
      };
    } catch (error) {
      if (error instanceof NotFoundException) {
        // rethrow not found exception (user not found)
        throw error;
      }
      throw new InternalServerErrorException('Failed to search for user otp');
    }
  }

  /**
   * Find User OTP by user ID and mode.
   * @param userId User ID
   * @param mode OTP mode
   * @returns UserOtpDto when found
   * @throws NotFoundException when user not found
   * @throws InternalServerErrorException when other errors occur
   */
  async findUserOtpByUserId(
    userId: number,
    mode: number,
  ): Promise<UserOtpDto | null> {
    try {
      const user = await this.prismaClient.user.findFirst({
        where: {
          user_id: userId,
        },
        select: {
          user_id: true,
          handle: true,
          status: true,
        },
      });

      if (!user) {
        throw new NotFoundException('User does not exist');
      }

      // get user_otp_email if it exists, we won't error out if it does not exist
      const userOtpEmail = await this.prismaClient.user_otp_email.findFirst({
        where: {
          user_id: userId,
          mode: mode,
        },
        select: {
          id: true,
          otp: true,
          expire_at: true,
          resend: true,
          fail_count: true,
        },
      });

      return {
        id: userOtpEmail?.id,
        userId: Number(user.user_id.toString()),
        handle: user.handle,
        status: user.status,
        otp: userOtpEmail?.otp,
        expireAt: userOtpEmail?.expire_at,
        resend: userOtpEmail?.resend,
        failCount: userOtpEmail?.fail_count,
      };
    } catch (error) {
      if (error instanceof NotFoundException) {
        // rethrow not found exception (user not found)
        throw error;
      }
      throw new InternalServerErrorException('Failed to search for user otp');
    }
  }

  /**
   * Updates user OTP with new duration and resend flag.
   * @param id ID of user otp email
   * @param duration New duration
   * @param resend Resend flag
   * @throws InternalServerErrorException When an error occurs updating user otp email
   */
  async updateUserOtpResend(id: number, duration: Date, resend: boolean) {
    try {
      await this.prismaClient.user_otp_email.update({
        where: {
          id: id,
        },
        data: {
          expire_at: duration,
          resend: resend,
        },
      });
    } catch (error) {
      this.logger.error(
        `Error updating user otp email: ${error.message}`,
        error.stack,
      );
      throw new InternalServerErrorException('Error updating user otp email');
    }
  }

  /**
   * Update user OTP attempts
   * @param id OTP ID
   * @param failCount New fail count
   * @throws InternalServerErrorException When an error occurs updating user otp email
   */
  async updateUserOtpAttempt(id: number, failCount: number) {
    try {
      await this.prismaClient.user_otp_email.update({
        where: {
          id: id,
        },
        data: {
          fail_count: failCount,
        },
      });
    } catch (error) {
      this.logger.error(
        `Error updating user otp email fail count: ${error.message}`,
        error.stack,
      );
      throw new InternalServerErrorException(
        "Error updating 'user otp email' fail count",
      );
    }
  }
}
