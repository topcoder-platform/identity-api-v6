import { ForbiddenException, Logger } from '@nestjs/common';
import { ADMIN_ROLE } from './constants';

const logger = new Logger('UserRoleAccess');

interface RolePrincipal {
  isMachine?: boolean;
  roles?: string[];
  scope?: string | string[];
  scopes?: string | string[];
}

/** Role scopes apply only to machine identities classified by the JWT middleware. */
export function requireUserRoleAccess(
  user: RolePrincipal,
  allowedScopes: readonly string[],
): void {
  if (user?.isMachine === true) {
    const raw = user.scopes ?? user.scope;
    const scopes = typeof raw === 'string' ? raw.split(/[\s,]+/) : raw;
    if (
      Array.isArray(scopes) &&
      allowedScopes.some((scope) => scopes.includes(scope))
    ) {
      return;
    }
  } else if (Array.isArray(user?.roles) && user.roles.includes(ADMIN_ROLE)) {
    return;
  }

  logger.warn(
    'Access denied: missing administrator role or required M2M scope.',
  );
  throw new ForbiddenException(
    'Administrator role or appropriate M2M scope is required to manage user roles.',
  );
}
