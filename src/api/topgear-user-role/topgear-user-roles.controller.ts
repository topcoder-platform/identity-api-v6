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
import { UserRolesService } from '../user-role/user-roles.service';
import { describeAccess } from '../../shared/swagger/access-description.util';

interface AuthenticatedRequest extends Request {
  authUser?: any;
  user?: any;
}

const TOPGEAR_ALL_SCOPES = [
  SCOPES.ALL_TOPGEAR_USER_ROLES,
  SCOPES.ALL_USERS_ROLE,
  SCOPES.ALL_ROLES,
  SCOPES.ALL_USERS,
];

const TOPGEAR_OPTIONS = { requireTopgear: true } as const;

@ApiTags('topgear-user-roles')
@ApiBearerAuth()
@Controller('topgear-user-roles')
@UseGuards(AuthRequiredGuard)
export class TopgearUserRolesController {
  constructor(private readonly userRolesService: UserRolesService) {}

  @Get(':identifier')
  @ApiOperation({
    summary: 'List roles assigned to a Topgear user by ID or handle',
    description: describeAccess({
      summary:
        'Retrieves Topgear-specific role assignments for the supplied member.',
      jwt: 'Requires a JWT with the `administrator` role.',
      m2m: 'Requires `read:topgear-user-roles` or a broader scope such as `all:topgear-user-roles`, `all:usersRole`, `all:roles`, or `all:user`.',
    }),
  })
  @ApiParam({
    name: 'identifier',
    description: 'Numeric user id or handle',
    required: true,
  })
  @ApiResponse({ status: HttpStatus.OK, type: [RoleResponseDto] })
  async listTopgearUserRoles(
    @Param('identifier') identifier: string,
    @Req() req: AuthenticatedRequest,
  ): Promise<RoleResponseDto[]> {
    const user = req.authUser ?? req.user;
    requireUserRoleAccess(user, [
      SCOPES.READ_TOPGEAR_USER_ROLES,
      ...TOPGEAR_ALL_SCOPES,
    ]);
    return this.userRolesService.getUserRoles(identifier, TOPGEAR_OPTIONS);
  }

  @Get(':identifier/:roleId')
  @ApiOperation({
    summary: 'Get a single role assigned to a Topgear user by role id',
    description: describeAccess({
      summary:
        'Returns the details of a single Topgear role assignment for the member.',
      jwt: 'Requires a JWT with the `administrator` role.',
      m2m: 'Requires `read:topgear-user-roles` or a broader scope such as `all:topgear-user-roles`, `all:usersRole`, `all:roles`, or `all:user`.',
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
  async getTopgearRoleForUser(
    @Param('identifier') identifier: string,
    @Param('roleId', ParseIntPipe) roleId: number,
    @Req() req: AuthenticatedRequest,
  ): Promise<RoleResponseDto> {
    const user = req.authUser ?? req.user;
    requireUserRoleAccess(user, [
      SCOPES.READ_TOPGEAR_USER_ROLES,
      ...TOPGEAR_ALL_SCOPES,
    ]);
    return this.userRolesService.getRoleForUser(
      identifier,
      roleId,
      TOPGEAR_OPTIONS,
    );
  }

  @Patch(':identifier')
  @ApiOperation({
    summary: 'Assign a role to the specified Topgear user',
    description: describeAccess({
      summary:
        'Assigns the provided role id to the target member, limited to Topgear contexts.',
      jwt: 'Requires a JWT with the `administrator` role.',
      m2m: 'Requires `write:topgear-user-roles` or a broader scope such as `all:topgear-user-roles`, `all:usersRole`, `all:roles`, or `all:user`.',
    }),
  })
  @ApiParam({
    name: 'identifier',
    description: 'Numeric user id or handle',
    required: true,
  })
  @ApiBody({ type: ModifyUserRoleDto })
  @ApiResponse({ status: HttpStatus.OK, type: RoleResponseDto })
  async assignTopgearRole(
    @Param('identifier') identifier: string,
    @Body() body: ModifyUserRoleDto,
    @Req() req: AuthenticatedRequest,
  ): Promise<RoleResponseDto> {
    const user = req.authUser ?? req.user;
    requireUserRoleAccess(user, [
      SCOPES.WRITE_TOPGEAR_USER_ROLES,
      ...TOPGEAR_ALL_SCOPES,
    ]);

    return this.userRolesService.assignRoleToUser(
      identifier,
      body.roleId,
      this.getOperatorId(user),
      TOPGEAR_OPTIONS,
    );
  }

  @Delete(':identifier/:roleId')
  @ApiOperation({
    summary: 'Remove a role from the specified Topgear user',
    description: describeAccess({
      summary: 'Removes the specified Topgear role assignment from the member.',
      jwt: 'Requires a JWT with the `administrator` role.',
      m2m: 'Requires `write:topgear-user-roles` or a broader scope such as `all:topgear-user-roles`, `all:usersRole`, `all:roles`, or `all:user`.',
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
  async removeTopgearRole(
    @Param('identifier') identifier: string,
    @Param('roleId', ParseIntPipe) roleId: number,
    @Req() req: AuthenticatedRequest,
  ): Promise<void> {
    const user = req.authUser ?? req.user;
    requireUserRoleAccess(user, [
      SCOPES.WRITE_TOPGEAR_USER_ROLES,
      ...TOPGEAR_ALL_SCOPES,
    ]);

    await this.userRolesService.removeRoleFromUser(
      identifier,
      roleId,
      TOPGEAR_OPTIONS,
    );
  }

  private getOperatorId(user: any): number | undefined {
    if (!user) {
      return undefined;
    }
    const maybeId = Number(user.userId ?? user.id ?? user.userID);
    return Number.isFinite(maybeId) ? maybeId : undefined;
  }
}
