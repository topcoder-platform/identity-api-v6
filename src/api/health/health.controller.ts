import {
  Controller,
  Get,
  Inject,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ApiExcludeController } from '@nestjs/swagger';
import { PrismaClient } from '@prisma/client';
import { PRISMA_CLIENT } from '../../shared/prisma/prisma.module';

const DB_CHECK_TIMEOUT_MS = 3000;

/**
 * Health check for the ALB target group and the ECS container check.
 * They used to call `GET /users/validateHandle`. That ran a user lookup every
 * 30 seconds on every task, and any rate limit on that route would have
 * marked tasks unhealthy.
 */
@ApiExcludeController()
@Controller('health')
export class HealthController {
  private readonly logger = new Logger(HealthController.name);

  constructor(
    @Inject(PRISMA_CLIENT) private readonly prismaClient: PrismaClient,
  ) {}

  /**
   * Returns 200 when the identity database answers a trivial query.
   * @returns `{ status: 'ok' }`
   * @throws ServiceUnavailableException when the database does not answer in time
   */
  @Get()
  async check(): Promise<{ status: string }> {
    let timer: NodeJS.Timeout | undefined;
    try {
      await Promise.race([
        this.prismaClient.$queryRaw`SELECT 1`,
        new Promise((_, reject) => {
          timer = setTimeout(
            () => reject(new Error('database check timed out')),
            DB_CHECK_TIMEOUT_MS,
          );
        }),
      ]);
      return { status: 'ok' };
    } catch (error) {
      this.logger.error(`Health check failed: ${(error as Error).message}`);
      throw new ServiceUnavailableException({ status: 'unavailable' });
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
}
