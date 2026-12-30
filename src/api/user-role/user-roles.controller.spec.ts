import { ForbiddenException } from '@nestjs/common';
import { ADMIN_ROLE, SCOPES } from '../../auth/constants';
import { UserRolesController } from './user-roles.controller';
import { UserRolesService } from './user-roles.service';

describe('UserRolesController authorization', () => {
  const service = {
    getUserRoles: jest.fn(),
    getRoleForUser: jest.fn(),
    assignRoleToUser: jest.fn(),
    removeRoleFromUser: jest.fn(),
  };
  const controller = new UserRolesController(
    service as unknown as UserRolesService,
  );
  const request = (claims: Record<string, unknown>) =>
    ({ authUser: claims }) as Parameters<UserRolesController['assignRole']>[2];

  beforeEach(() => jest.clearAllMocks());

  it.each([
    { isMachine: false, scope: SCOPES.UPDATE_USERS_ROLE },
    { isMachine: false, scopes: [SCOPES.ALL_USERS_ROLE] },
    { scope: SCOPES.ALL_USERS_ROLE },
    { isMachine: 'false', scope: SCOPES.UPDATE_USERS_ROLE },
    { isMachine: 'true', scope: SCOPES.UPDATE_USERS_ROLE },
    { isAdmin: true, isMachine: false },
  ])('rejects a non-admin self-assignment with %j', async (claims) => {
    const req = request({ userId: 42, roles: ['member'], ...claims });
    await expect(
      controller.assignRole('42', { roleId: 7 }, req),
    ).rejects.toThrow(ForbiddenException);
    expect(service.assignRoleToUser).not.toHaveBeenCalled();
  });

  it('rejects user scopes for other subjects and all role operations', async () => {
    const req = request({
      userId: 42,
      isMachine: false,
      scopes: [SCOPES.ALL_USERS_ROLE],
    });
    await expect(controller.listUserRoles('other', req)).rejects.toThrow(
      ForbiddenException,
    );
    await expect(controller.getRoleForUser('other', 7, req)).rejects.toThrow(
      ForbiddenException,
    );
    await expect(
      controller.assignRole('other', { roleId: 7 }, req),
    ).rejects.toThrow(ForbiddenException);
    await expect(controller.removeRole('other', 7, req)).rejects.toThrow(
      ForbiddenException,
    );
    for (const method of Object.values(service)) {
      expect(method).not.toHaveBeenCalled();
    }
  });

  it('allows an administrator and preserves the operator ID', async () => {
    const req = request({ userId: 42, roles: [ADMIN_ROLE], isMachine: false });
    await controller.assignRole('other', { roleId: 7 }, req);
    expect(service.assignRoleToUser).toHaveBeenCalledWith('other', 7, 42);
  });

  it.each([
    { scope: 'openid update:usersRole' },
    { scopes: [SCOPES.ALL_USERS_ROLE] },
  ])('allows a machine with %j to assign a role', async (claims) => {
    await controller.assignRole(
      'other',
      { roleId: 7 },
      request({ isMachine: true, ...claims }),
    );
    expect(service.assignRoleToUser).toHaveBeenCalledTimes(1);
  });

  it('requires a matching scope for machines even with an admin flag', async () => {
    const req = request({ isMachine: true, isAdmin: true });
    await expect(
      controller.assignRole('other', { roleId: 7 }, req),
    ).rejects.toThrow(ForbiddenException);
    expect(service.assignRoleToUser).not.toHaveBeenCalled();
  });

  it('allows a machine with delete scope to remove a role', async () => {
    const req = request({
      isMachine: true,
      scopes: [SCOPES.DELETE_USERS_ROLE],
    });
    await controller.removeRole('other', 7, req);
    expect(service.removeRoleFromUser).toHaveBeenCalledWith('other', 7);
  });

  it('limits a read-only machine to reads', async () => {
    const req = request({ isMachine: true, scopes: [SCOPES.READ_USERS_ROLE] });
    await controller.listUserRoles('other', req);
    expect(service.getUserRoles).toHaveBeenCalledWith('other');
    await expect(
      controller.assignRole('other', { roleId: 7 }, req),
    ).rejects.toThrow(ForbiddenException);
    await expect(controller.removeRole('other', 7, req)).rejects.toThrow(
      ForbiddenException,
    );
    expect(service.assignRoleToUser).not.toHaveBeenCalled();
    expect(service.removeRoleFromUser).not.toHaveBeenCalled();
  });
});
