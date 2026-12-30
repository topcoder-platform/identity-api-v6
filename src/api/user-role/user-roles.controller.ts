import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseIntPipe,
  Patch,
  Req,
  UseGuards,
} from '@nestjs/common';
import { Request } from 'express';
import {
  ApiBearerAuth,
  ApiBody,
  ApiOperation,
  ApiParam,
  ApiResponse,
  ApiTags,
} from '@nestjs/swagger';
import { AuthRequiredGuard } from '../../auth/guards/auth-required.guard';
import { SCOPES } from '../../auth/constants';
import { requireUserRoleAccess } from '../../auth/user-role-access';
import { RoleResponseDto } from '../../dto/role/role.dto';
import { ModifyUserRoleDto } from '../../dto/user-role/user-role.dto';
import { UserRolesService } from './user-roles.service';
import { describeAccess } from '../../shared/swagger/access-description.util';

interface AuthenticatedRequest extends Request {
  authUser?: any;
  user?: any;
}

@ApiTags('user-roles')
@ApiBearerAuth()
@Controller('user-roles')
@UseGuards(AuthRequiredGuard)
export class UserRolesController {
  constructor(private readonly userRolesService: UserRolesService) {}

  @Get(':identifier')
  @ApiOperation({
    summary: 'List roles assigned to a user by ID or Topcoder member handle',
    description: describeAccess({
      summary: 'Retrieves all role assignments for the identified member.',
      jwt: 'Requires a JWT with the `administrator` role.',
      m2m: ['read:usersRole', 'all:usersRole'],
    }),
  })
  @ApiParam({
    name: 'identifier',
    description: 'Numeric user id or Topcoder member handle',
    required: true,
  })
  @ApiResponse({ status: HttpStatus.OK, type: [RoleResponseDto] })
  async listUserRoles(
    @Param('identifier') identifier: string,
    @Req() req: AuthenticatedRequest,
  ): Promise<RoleResponseDto[]> {
    const user = req.authUser ?? req.user;
    requireUserRoleAccess(user, [
      SCOPES.READ_USERS_ROLE,
      SCOPES.ALL_USERS_ROLE,
    ]);
    return this.userRolesService.getUserRoles(identifier);
  }

  @Get(':identifier/:roleId')
  @ApiOperation({
    summary: 'Get a single role assigned to a user by role id',
    description: describeAccess({
      summary:
        'Retrieves a specific role assignment for the given member and role id.',
      jwt: 'Requires a JWT with the `administrator` role.',
      m2m: ['read:usersRole', 'all:usersRole'],
    }),
  })
  @ApiParam({
    name: 'identifier',
    description: 'Numeric user id or handle',
    required: true,
  })
  @ApiParam({
    name: 'roleId',
    description: 'Role id to retrieve',
    required: true,
    type: Number,
  })
  @ApiResponse({ status: HttpStatus.OK, type: RoleResponseDto })
  async getRoleForUser(
    @Param('identifier') identifier: string,
    @Param('roleId', ParseIntPipe) roleId: number,
    @Req() req: AuthenticatedRequest,
  ): Promise<RoleResponseDto> {
    const user = req.authUser ?? req.user;
    requireUserRoleAccess(user, [
      SCOPES.READ_USERS_ROLE,
      SCOPES.ALL_USERS_ROLE,
    ]);
    return this.userRolesService.getRoleForUser(identifier, roleId);
  }

  @Patch(':identifier')
  @ApiOperation({
    summary: 'Assign a role to the specified user',
    description: describeAccess({
      summary:
        'Adds the provided role id to the user identified by id or handle.',
      jwt: 'Requires a JWT with the `administrator` role.',
      m2m: ['update:usersRole', 'all:usersRole'],
    }),
  })
  @ApiParam({
    name: 'identifier',
    description: 'Numeric user id or handle',
    required: true,
  })
  @ApiBody({ type: ModifyUserRoleDto })
  @ApiResponse({ status: HttpStatus.OK, type: RoleResponseDto })
  async assignRole(
    @Param('identifier') identifier: string,
    @Body() body: ModifyUserRoleDto,
    @Req() req: AuthenticatedRequest,
  ): Promise<RoleResponseDto> {
    const user = req.authUser ?? req.user;
    requireUserRoleAccess(user, [
      SCOPES.UPDATE_USERS_ROLE,
      SCOPES.ALL_USERS_ROLE,
    ]);

    return this.userRolesService.assignRoleToUser(
      identifier,
      body.roleId,
      this.getOperatorId(user),
    );
  }

  @Delete(':identifier/:roleId')
  @ApiOperation({
    summary: 'Remove a role from the specified user',
    description: describeAccess({
      summary: 'Deletes the specified role assignment from the target member.',
      jwt: 'Requires a JWT with the `administrator` role.',
      m2m: ['delete:usersRole', 'all:usersRole'],
    }),
  })
  @ApiParam({
    name: 'identifier',
    description: 'Numeric user id or handle',
    required: true,
  })
  @ApiParam({
    name: 'roleId',
    description: 'Role id to delete',
    required: true,
    type: Number,
  })
  @ApiResponse({ status: HttpStatus.NO_CONTENT })
  @HttpCode(HttpStatus.NO_CONTENT)
  async removeRole(
    @Param('identifier') identifier: string,
    @Param('roleId', ParseIntPipe) roleId: number,
    @Req() req: AuthenticatedRequest,
  ): Promise<void> {
    const user = req.authUser ?? req.user;
    requireUserRoleAccess(user, [
      SCOPES.DELETE_USERS_ROLE,
      SCOPES.ALL_USERS_ROLE,
    ]);

    await this.userRolesService.removeRoleFromUser(identifier, roleId);
  }

  private getOperatorId(user: any): number | undefined {
    if (!user) {
      return undefined;
    }
    const maybeId = Number(user.userId ?? user.id ?? user.userID);
    return Number.isFinite(maybeId) ? maybeId : undefined;
  }
}
