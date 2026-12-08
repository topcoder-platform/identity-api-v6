import { CanActivate, ForbiddenException, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

@Injectable()
export class IdentityTokenIssuanceGuard implements CanActivate {
  constructor(private readonly config: ConfigService) {}

  canActivate(): boolean {
    if (
      this.config.get<string>('IDENTITY_TOKEN_ISSUANCE_ENABLED', 'true') !==
      'true'
    ) {
      throw new ForbiddenException('Identity token issuance is disabled.');
    }
    return true;
  }
}
