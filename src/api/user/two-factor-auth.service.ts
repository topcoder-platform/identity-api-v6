import {
  Injectable,
  Inject,
  Logger,
  InternalServerErrorException,
  NotFoundException,
  BadRequestException,
} from '@nestjs/common';
import { PRISMA_CLIENT } from '../../shared/prisma/prisma.module';
import { Prisma, PrismaClient } from '@prisma/client';
import { ConfigService } from '@nestjs/config';
import { EventService } from '../../shared/event/event.service';
import { UserService } from './user.service';
import { Cache } from 'cache-manager';
import { CACHE_MANAGER } from '@nestjs/cache-manager';
import { AuthenticatedUser } from '../../core/auth/jwt.strategy';
import * as DTOs from '../../dto/user/user.dto';
import { SlackService } from '../../shared/slack/slack.service';
import { AuthFlowService } from './auth-flow.service'; // For OTP completion
import { RoleService } from '../role/role.service';

// 2FA itself is handled by Auth0. This service only reads and (for admins)
// updates the stored MFA/DICE flags. The identity-api OTP login flow
// (sendOtp/checkOtp/resendOtpEmail) was retired on 2026-12-18.

@Injectable()
export class TwoFactorAuthService {
  private readonly logger = new Logger(TwoFactorAuthService.name);

  constructor(
    @Inject(PRISMA_CLIENT)
    private readonly prismaClient: PrismaClient,
    @Inject(CACHE_MANAGER) private readonly cacheManager: Cache,
    private readonly configService: ConfigService,
    private readonly eventService: EventService,
    private readonly userService: UserService, // For user lookups
    private readonly slackService: SlackService,
    private readonly authFlowService: AuthFlowService, // Injected for login completion
    private readonly roleService: RoleService,
  ) {}

  async getUser2faStatus(
    userIdString: string,
  ): Promise<DTOs.User2faResponseDto> {
    this.logger.log(`Getting 2FA status for user: ${userIdString}`);
    const userId = parseInt(userIdString, 10);
    if (isNaN(userId)) {
      throw new BadRequestException('Invalid user ID format.');
    }

    const user2fa = await this.prismaClient.user_2fa.findUnique({
      where: { user_id: userId },
      select: {
        id: true,
        mfa_enabled: true,
        created_by: true,
        created_at: true,
        modified_by: true,
        modified_at: true,
      },
    });

    if (!user2fa) {
      throw new NotFoundException('User does not exist'); // same as UserResource.java line 1610
    }

    return {
      id: user2fa.id,
      userId: userId,
      mfaEnabled: user2fa.mfa_enabled,
      createdBy: Number(user2fa.created_by ?? 0),
      createdAt: user2fa.created_at?.toISOString(),
      modifiedBy: Number(user2fa.modified_by ?? 0),
      modifiedAt: user2fa.modified_at?.toISOString(),
    };
  }

  async updateUser2faStatus(
    userIdString: string,
    dto: DTOs.User2faDto,
    authUser: AuthenticatedUser,
  ): Promise<DTOs.User2faDto> {
    this.logger.log(
      `Updating 2FA status for user: ${userIdString} by ${authUser.userId}`,
    );
    const userId = parseInt(userIdString, 10);
    if (isNaN(userId)) {
      throw new BadRequestException('Invalid user ID format.');
    }

    if (dto.mfaEnabled === undefined && dto.diceEnabled === undefined) {
      throw new BadRequestException(
        'At least one of mfaEnabled or diceEnabled must be provided.',
      );
    }
    // Per Java logic, enabling DICE was not allowed directly via this endpoint.
    if (dto.diceEnabled === true) {
      throw new BadRequestException(
        'DICE cannot be enabled directly through this endpoint. Use DICE connection flow.',
      );
    }

    let user2fa = await this.prismaClient.user_2fa.findUnique({
      where: { user_id: userId },
    });
    /**
     const oldDiceStatus = user2fa?.dice_enabled ?? false;
    const userHandle =
      (
        await this.prismaClient.user.findUnique({
          where: { user_id: userId },
          select: { handle: true },
        })
      )?.handle || userIdString;
     */

    const dataToUpdate: Prisma.user_2faUpdateInput = {};
    if (dto.mfaEnabled !== undefined) {
      dataToUpdate.mfa_enabled = dto.mfaEnabled;
      if (dto.mfaEnabled === false) {
        // If MFA is disabled, DICE must also be disabled.
        dataToUpdate.dice_enabled = false;
      }
    }
    if (
      dto.diceEnabled !== undefined &&
      dataToUpdate.mfa_enabled !== false &&
      dto.mfaEnabled !== false
    ) {
      // Only update DICE if MFA isn't being disabled now or in this update
      dataToUpdate.dice_enabled = dto.diceEnabled;
    }

    // Prisma handles created_by/modified_by if setup with a default or through a lifecycle hook typically.
    // If not, they need to be explicitly set. Assuming 'modified_by' is part of the schema.
    if (authUser && authUser.userId) {
      dataToUpdate.modified_by = parseInt(authUser.userId, 10);
      dataToUpdate.modified_at = new Date();
    }

    if (!user2fa) {
      this.logger.log(
        `No existing user_2fa record for user ${userId}. Creating new record.`,
      );
      const emailCount = await this.prismaClient.email.count({
        where: { user_id: userId },
      });
      if (emailCount > 1) {
        this.logger.warn(
          `User ${userId} has multiple emails (${emailCount}) and is setting up 2FA for the first time.`,
        );
      }
      const mfaEnabledForCreate = dto.mfaEnabled ?? false;
      let diceEnabledForCreate = dto.diceEnabled ?? false;
      if (!mfaEnabledForCreate) {
        diceEnabledForCreate = false;
      }
      if (dto.diceEnabled && !mfaEnabledForCreate) {
        diceEnabledForCreate = false;
        this.logger.warn(
          'Attempt to create 2FA record with DICE enabled but MFA disabled. Forcing DICE to disabled.',
        );
      }

      const createData: Prisma.user_2faUncheckedCreateInput = {
        user_id: userId,
        mfa_enabled: mfaEnabledForCreate,
        dice_enabled: diceEnabledForCreate,
        created_by: 0,
        modified_by: 0,
        created_at: new Date(),
        modified_at: new Date(),
      };
      if (authUser && authUser.userId) {
        const operatorNumericId = parseInt(authUser.userId, 10);
        if (!isNaN(operatorNumericId)) {
          createData.created_by = operatorNumericId;
          createData.modified_by = operatorNumericId;
        } else {
          this.logger.error(
            'CRITICAL: authUser.userId could not be parsed to number for created_by/modified_by on user_2fa creation.',
          );
          throw new InternalServerErrorException(
            'Operator ID could not be determined for audit fields.',
          );
        }
      } else {
        this.logger.error(
          'CRITICAL: AuthUser not available for setting created_by/modified_by on user_2fa creation. These fields might be mandatory.',
        );
        throw new InternalServerErrorException(
          'Operator context not available for audit fields.',
        );
      }

      user2fa = await this.prismaClient.user_2fa.create({
        data: createData,
      });
    } else {
      const updatePayload: Prisma.user_2faUpdateArgs['data'] = {
        ...dataToUpdate,
      };
      if (
        Object.keys(updatePayload).some(
          (key) =>
            key !== 'modified_by' &&
            updatePayload[key] !== undefined &&
            user2fa[key] !== updatePayload[key],
        )
      ) {
        user2fa = await this.prismaClient.user_2fa.update({
          where: { user_id: userId },
          data: updatePayload,
        });
      } else {
        this.logger.log(
          `No actual changes to 2FA status for user ${userId}. Skipping update.`,
        );
      }
    }

    // Dice logic not part of new implementation
    // // If DICE was enabled and is now being disabled (implicitly by mfaEnabled: false)
    // if (oldDiceStatus && !user2fa.dice_enabled) {
    //   this.logger.log(
    //     `DICE was enabled and is now disabled for user ${userId}. Deleting DICE connection if any.`,
    //   );
    //   await this.prismaClient.dice_connection.deleteMany({
    //     where: { user_id: userId },
    //   });
    //   this.slackService
    //     .sendNotification('DICE disabled :crying_cat_face:', userHandle)
    //     .catch((e) => this.logger.error('Slack notification failed', e));
    // }

    return {
      mfaEnabled: user2fa.mfa_enabled,
      diceEnabled: user2fa.dice_enabled,
    };
  }
}
