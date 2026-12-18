import { Global, Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { AccountRateLimitService } from './account-rate-limit.service';

/** Provides the shared per-account rate limiter. */
@Global()
@Module({
  imports: [ConfigModule],
  providers: [AccountRateLimitService],
  exports: [AccountRateLimitService],
})
export class RateLimitModule {}
