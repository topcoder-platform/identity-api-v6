import { Module } from '@nestjs/common';
import { HealthController } from './health.controller';

/** Exposes `GET /v6/health`. */
@Module({ controllers: [HealthController] })
export class HealthModule {}
