import { CanActivate, ForbiddenException, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

@Injectable()
export class IdentityTokenIssuanceGuard implements CanActivate {
  constructor(private readonly config: ConfigService) {}

  canActivate(): boolean {
    const enabled =
      this.config.get<string>('IDENTITY_ISSUANCE_ENABLED') ??
      this.config.get<string>('IDENTITY_TOKEN_ISSUANCE_ENABLED', 'true');
    if (enabled !== 'true') {
      throw new ForbiddenException('Identity token issuance is disabled.');
    }
    return true;
  }
}
