import { AccessTokenSigner } from './access-token-signer.service';
import { Test, TestingModule } from '@nestjs/testing';
import { CACHE_MANAGER } from '@nestjs/cache-manager';
import {
  BadRequestException,
  InternalServerErrorException,
  UnauthorizedException,
} from '@nestjs/common';
import { AuthorizationService } from './authorization.service';
import { Auth0Service } from '../../shared/auth0/auth0.service';
import { UserService } from '../user/user.service';
import { AuthDataStore } from './auth-data-store.service';
import { ZendeskAuthPlugin } from './zendesk.service';
import { ConfigurationService } from '../../config/configuration.service';
import { UserProfileHelper } from './user-profile.helper';
import {
  AuthorizationCreateDto,
  AuthorizationForm,
  GetTokenQueryDto,
  ValidateClientQueryDto,
} from '../../dto/authorization/authorization.dto';
import { UserProfileDto } from '../../dto/user/user.dto';
import { CommonUtils } from '../../shared/util/common.utils';

describe('AuthorizationService', () => {
  let service: AuthorizationService;
  const mockCacheManager = {
    get: jest.fn(),
    set: jest.fn(),
    del: jest.fn(),
  };
  const mockAuth0Service = {
    getToken: jest.fn(),
    refreshToken: jest.fn(),
    verifyToken: jest.fn(),
    revokeRefreshToken: jest.fn(),
    domain: 'test.auth0.com',
    clientId: 'test-client-id',
  };
  const mockUserService = {
    generateSSOToken: jest.fn(),
    findUserById: jest.fn(),
  };
  const mockAuthDataStore = {
    renew: jest.fn(),
    put: jest.fn(),
    get: jest.fn(),
    delete: jest.fn(),
  };
  const mockZendeskPlugin = {
    process: jest.fn(),
  };
  const mockPrisma = {
    client: {
      findUnique: jest.fn(),
    },
    roleAssignment: {
      findMany: jest.fn(),
    },
    user: {
      update: jest.fn(),
    },
  };
  const mockUserProfileHelper = {
    createProfile: jest.fn(),
    getUserIdByProfile: jest.fn(),
  };
  const mockConfigService = {
    getAuthorizationService: jest.fn().mockReturnValue({
      cookieExpirySeconds: 3600,
    }),
    getCommon: jest.fn().mockReturnValue({
      authDomain: 'test.com',
      jwtExpirySeconds: 3600,
      authSecret: 'secret',
      validIssuers: ['https://test.com'],
    }),
    getServiceAccounts: jest
      .fn()
      .mockReturnValue([
        { clientId: 'client1', secret: 'secret1', contextUserId: '123' },
      ]),
  };

  let parseHeaderSpy: jest.SpyInstance;
  let parseClaimsSpy: jest.SpyInstance;
  let generateJwtSpy: jest.SpyInstance;

  beforeEach(async () => {
    jest.clearAllMocks();
    mockUserProfileHelper.createProfile.mockReturnValue({
      providerType: 'twitter',
    });
    mockUserProfileHelper.getUserIdByProfile.mockResolvedValue(123);
    mockPrisma.roleAssignment.findMany.mockResolvedValue([]);
    mockAuthDataStore.renew.mockImplementation(async (token, target, issue) => {
      const current = await mockAuthDataStore.get(token, target);
      if (current?.token !== token)
        throw new UnauthorizedException('Invalid authorization session');
      const updated = await issue(current);
      await mockAuthDataStore.put(updated);
      return updated;
    });
    mockUserService.generateSSOToken.mockResolvedValue('sso-cookie');
    mockCacheManager.get.mockResolvedValue('state123');
    mockAuth0Service.verifyToken.mockResolvedValue({
      userId: 123,
      email_verified: true,
    });
    mockUserService.findUserById.mockResolvedValue({
      status: 'A',
      primaryEmailStatusId: 1,
    });

    parseHeaderSpy = jest
      .spyOn(CommonUtils, 'parseJWTHeader')
      .mockImplementation(() => {
        return { alg: 'HS256' };
      });
    parseClaimsSpy = jest
      .spyOn(CommonUtils, 'parseJWTClaims')
      .mockImplementation(() => {
        return {
          exp: Math.floor(Date.now() / 1000) + 86400,
          iss: 'https://api.test.com',
          userId: 123,
          email_verified: true,
        };
      });
    jest.spyOn(CommonUtils, 'verifyJwtToken').mockResolvedValue({});
    generateJwtSpy = jest
      .spyOn(CommonUtils, 'generateJwt')
      .mockImplementation(() => {
        return 'issued-token';
      });

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuthorizationService,
        {
          provide: AccessTokenSigner,
          useValue: {
            getIssuer: () => 'https://api.test.com',
            sign: (payload: Record<string, unknown>) =>
              CommonUtils.generateJwt(
                payload,
                mockConfigService.getCommon().authSecret,
                { algorithm: 'HS256' },
              ),
          },
        },
        { provide: CACHE_MANAGER, useValue: mockCacheManager },
        { provide: Auth0Service, useValue: mockAuth0Service },
        { provide: UserService, useValue: mockUserService },
        { provide: AuthDataStore, useValue: mockAuthDataStore },
        { provide: ZendeskAuthPlugin, useValue: mockZendeskPlugin },
        { provide: 'PRISMA_CLIENT', useValue: mockPrisma },
        { provide: UserProfileHelper, useValue: mockUserProfileHelper },
        { provide: ConfigurationService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get<AuthorizationService>(AuthorizationService);
  });

  afterEach(() => {
    parseHeaderSpy.mockRestore();
    parseClaimsSpy.mockRestore();
    generateJwtSpy.mockRestore();
  });

  describe('loginRedirect', () => {
    it('should redirect to auth0 login page', async () => {
      const mockReq = {
        hostname: 'test.com',
        secure: true,
        headers: { referer: 'https://test.com' },
        get: () => 'test.com',
      } as any;
      const mockRes = { redirect: jest.fn() } as any;

      await service.loginRedirect(mockReq, mockRes);

      expect(mockCacheManager.set).toHaveBeenCalled();
      expect(mockRes.redirect).toHaveBeenCalled();
      expect(mockRes.redirect.mock.calls[0][0]).toEqual(302);
      expect(mockRes.redirect.mock.calls[0][1]).toContain('test.auth0.com');
    });

    it('should redirect to https when hostname is in tc domains', async () => {
      const mockReq = {
        hostname: 'topcoder.com',
        secure: false,
        headers: { referer: 'https://test.com' },
        get: () => 'test.com',
      } as any;
      const mockRes = { redirect: jest.fn() } as any;

      await service.loginRedirect(mockReq, mockRes);

      expect(mockCacheManager.set).toHaveBeenCalled();
      expect(mockRes.redirect).toHaveBeenCalled();
      expect(mockRes.redirect.mock.calls[0][0]).toEqual(302);
      expect(mockRes.redirect.mock.calls[0][1]).toContain(
        'https://test.auth0.com',
      );
    });

    it('should redirect to "next" parameter', async () => {
      const mockReq = {
        hostname: 'topcoder.com',
        secure: false,
        headers: { referer: 'https://test.com' },
        get: () => 'test.com',
      } as any;
      const mockRes = { redirect: jest.fn() } as any;

      await service.loginRedirect(
        mockReq,
        mockRes,
        'https://connect.topcoder.com/challenges',
      );

      expect(mockCacheManager.set).toHaveBeenCalled();
      expect(mockRes.redirect).toHaveBeenCalled();
      expect(mockRes.redirect.mock.calls[0][0]).toEqual(302);
      expect(mockRes.redirect.mock.calls[0][1]).toContain(
        'connect.topcoder.com',
      );
    });

    it('should replace an attacker-controlled redirect with the safe default', async () => {
      const mockReq = {
        hostname: 'topcoder.com',
        secure: true,
        headers: {},
      } as any;
      const mockRes = { redirect: jest.fn() } as any;

      await service.loginRedirect(
        mockReq,
        mockRes,
        'https://topcoder.com.attacker.example/phish',
      );

      const authorizeUrl = mockRes.redirect.mock.calls[0][1];
      expect(authorizeUrl).toContain('www.topcoder.com');
      expect(authorizeUrl).not.toContain('attacker.example');
    });

    it('should redirect to topcoder if redirect url is empty', async () => {
      const mockReq = {
        hostname: 'topcoder.com',
        secure: false,
        headers: {},
        get: () => 'test.com',
      } as any;
      const mockRes = { redirect: jest.fn() } as any;

      await service.loginRedirect(mockReq, mockRes);

      expect(mockCacheManager.set).toHaveBeenCalled();
      expect(mockRes.redirect).toHaveBeenCalled();
      expect(mockRes.redirect.mock.calls[0][0]).toEqual(302);
      const authorizeUrl = new URL(mockRes.redirect.mock.calls[0][1]);
      const callbackUrl = new URL(
        authorizeUrl.searchParams.get('redirect_uri'),
      );
      expect(callbackUrl.searchParams.get('redirectUrl')).toBe(
        'https://www.topcoder.com/',
      );
    });
  });

  describe('getTokenByAuthorizationCode', () => {
    it('should handle login_required error by redirecting', async () => {
      const mockReq = {
        hostname: 'test.com',
        secure: true,
        get: () => 'test.com',
      } as any;
      const mockRes = { redirect: jest.fn() } as any;
      const dto: GetTokenQueryDto = {
        error: 'login_required',
        state: 'state123',
        redirectUrl: 'https://test.com',
      };
      mockUserService.generateSSOToken.mockResolvedValue('sso-cookie');
      mockCacheManager.get.mockResolvedValue('state123');

      await service.getTokenByAuthorizationCode(mockReq, mockRes, dto);

      expect(mockRes.redirect).toHaveBeenCalled();
      expect(mockRes.redirect.mock.calls[0][0]).toContain('test.auth0.com');
    });

    it('should reject an external callback redirect', async () => {
      const mockReq = { get: () => 'test.com' } as any;
      const mockRes = {} as any;
      const dto: GetTokenQueryDto = {
        code: 'valid-code',
        state: 'state123',
        redirectUrl: 'https://topcoder.com.attacker.example/phish',
      };

      await expect(
        service.getTokenByAuthorizationCode(mockReq, mockRes, dto),
      ).rejects.toThrow(BadRequestException);
    });

    it('should reject a redirect that differs from the state-bound URL', async () => {
      const mockReq = { get: () => 'test.com' } as any;
      const mockRes = {} as any;
      const dto: GetTokenQueryDto = {
        code: 'valid-code',
        state: 'state123',
        redirectUrl: 'https://www.topcoder.com/changed',
      };
      mockCacheManager.get.mockResolvedValue({
        state: 'state123',
        redirectUrl: 'https://www.topcoder.com/original',
      });

      await expect(
        service.getTokenByAuthorizationCode(mockReq, mockRes, dto),
      ).rejects.toThrow('Invalid authorization state.');
    });

    it('should throw BadRequestException for missing code', async () => {
      const mockReq = { get: () => 'test.com' } as any;
      const mockRes = {} as any;
      const dto: GetTokenQueryDto = {
        code: '',
        state: 'state123',
        redirectUrl: 'https://test.com',
      };

      await expect(
        service.getTokenByAuthorizationCode(mockReq, mockRes, dto),
      ).rejects.toThrow(BadRequestException);
    });

    it('should throw BadRequestException for missing redirectUrl', async () => {
      const mockReq = { get: () => 'test.com' } as any;
      const mockRes = {} as any;
      const dto: GetTokenQueryDto = {
        code: 'test code',
        state: 'state123',
        redirectUrl: '',
      };

      await expect(
        service.getTokenByAuthorizationCode(mockReq, mockRes, dto),
      ).rejects.toThrow(BadRequestException);
    });

    it('should throw BadRequestException for missing state', async () => {
      const mockReq = { get: () => 'test.com' } as any;
      const mockRes = {} as any;
      const dto: GetTokenQueryDto = {
        code: 'test code',
        state: '',
        redirectUrl: 'https://test.com',
      };

      await expect(
        service.getTokenByAuthorizationCode(mockReq, mockRes, dto),
      ).rejects.toThrow(BadRequestException);
    });

    it('should throw InternalServerErrorException if no cache state found', async () => {
      const mockReq = { get: () => 'test.com' } as any;
      const mockRes = {} as any;
      const dto: GetTokenQueryDto = {
        code: 'test code',
        state: 'test-state',
        redirectUrl: 'https://test.com',
      };
      mockCacheManager.get.mockResolvedValue(null);

      await expect(
        service.getTokenByAuthorizationCode(mockReq, mockRes, dto),
      ).rejects.toThrow(InternalServerErrorException);
    });

    it('should process valid authorization code', async () => {
      const mockReq = { get: () => 'test.com' } as any;
      const mockRes = {
        cookie: jest.fn(),
        redirect: jest.fn(),
      } as any;
      const dto: GetTokenQueryDto = {
        code: 'valid-code',
        state: 'valid-state',
        redirectUrl: 'https://test.com',
      };

      mockCacheManager.get.mockResolvedValue('valid-state');
      mockAuth0Service.getToken.mockResolvedValue({
        access_token: 'access-token',
        refresh_token: 'refresh-token',
        id_token: 'id-token',
      });

      await service.getTokenByAuthorizationCode(mockReq, mockRes, dto);

      expect(mockAuth0Service.getToken).toHaveBeenCalledWith(
        dto.code,
        'https://test.com/v6/authorizations?redirectUrl=https%3A%2F%2Ftest.com%2F',
      );
      expect(mockCacheManager.set).toHaveBeenCalled();
      expect(mockRes.cookie).toHaveBeenCalledTimes(2);
      expect(mockRes.redirect).toHaveBeenCalledWith(
        new URL(dto.redirectUrl).toString(),
      );
    });
  });

  describe('createObject', () => {
    it('should create authorization from request', async () => {
      const mockReq = {
        headers: {
          authorization: 'Auth0Code test-code',
          referer: 'https://topcoder-dev.com',
        },
        cookies: { rememberMe: true },
        get: () => 'test.com',
      } as any;
      const mockRes = { cookie: jest.fn() } as any;

      mockAuth0Service.getToken.mockResolvedValue({
        id_token: 'id-token',
        refresh_token: 'refresh-token',
      });
      const profile = new UserProfileDto();
      profile.providerType = 'twitter';
      profile.provider = 'twitter';
      profile.userId = 'test-user';
      profile.name = 'test-user';
      mockUserProfileHelper.createProfile.mockReturnValue(profile);
      mockUserProfileHelper.getUserIdByProfile.mockReturnValue(123);
      mockUserService.findUserById.mockResolvedValue({
        status: 'A',
        primaryEmailStatusId: 1,
        handle: 'testuser',
        primaryEmailAddress: 'test@test.com',
      });
      mockPrisma.roleAssignment.findMany.mockResolvedValue([]);

      const result = await service.createObject(mockReq, mockRes, null);

      expect(result).toBeDefined();
      expect(result.token).toBeDefined();
      expect(mockAuthDataStore.put).toHaveBeenCalled();
    });

    it('should create authorization from DTO', async () => {
      const mockReq = { get: () => 'test.com' } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const dto: AuthorizationCreateDto = {
        externalToken: 'test-token',
        refreshToken: 'refresh-token',
      };

      mockUserProfileHelper.getUserIdByProfile.mockReturnValue(123);
      mockUserService.findUserById.mockResolvedValue({
        status: 'A',
        primaryEmailStatusId: 1,
        handle: 'testuser',
        primaryEmailAddress: 'test@test.com',
      });
      mockPrisma.roleAssignment.findMany.mockResolvedValue([]);
      (CommonUtils.parseJWTHeader as jest.Mock).mockReturnValue({
        alg: 'HS256',
      });

      const result = await service.createObject(mockReq, mockRes, dto);

      expect(result).toBeDefined();
      expect(result.token).toBeDefined();
      expect(mockAuthDataStore.put).toHaveBeenCalled();
    });

    it('writes the verified ID token when the issuer returns an opaque access token', async () => {
      parseHeaderSpy.mockReturnValue({ alg: 'RS256' });
      const claims = parseClaimsSpy.getMockImplementation();
      parseClaimsSpy.mockImplementation((token) => {
        if (token === 'opaque-access') throw new Error('opaque token');
        return claims(token);
      });
      mockAuth0Service.refreshToken.mockResolvedValue({
        access_token: 'opaque-access',
        id_token: 'renewed-id',
      });
      const res = { cookie: jest.fn() } as any;
      const result = await service.createObject({ cookies: {} } as any, res, {
        externalToken: 'previous-id',
        refreshToken: 'grant',
      });
      expect(result.token).toBe('issued-token');
      expect(result.refreshToken).toBe('grant');
      expect(res.cookie).toHaveBeenCalledWith(
        'tcjwt',
        'renewed-id',
        expect.objectContaining({ maxAge: 3600000 }),
      );
    });

    it('should create authorization from DTO for RS256 algorithm token', async () => {
      const mockReq = { get: () => 'test.com' } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const dto: AuthorizationCreateDto = {
        externalToken: 'test-token',
        refreshToken: 'refresh-token',
      };

      mockCacheManager.del.mockResolvedValue(null);
      mockCacheManager.set.mockResolvedValue(null);
      mockAuth0Service.refreshToken.mockResolvedValue({
        access_token: 'new-access',
        refresh_token: 'new-grant',
      });
      mockUserProfileHelper.getUserIdByProfile.mockReturnValue(123);
      mockUserService.findUserById.mockResolvedValue({
        status: 'A',
        primaryEmailStatusId: 1,
        handle: 'testuser',
        primaryEmailAddress: 'test@test.com',
      });
      mockPrisma.roleAssignment.findMany.mockResolvedValue([]);
      (CommonUtils.parseJWTHeader as jest.Mock).mockReturnValue({
        alg: 'RS256',
      });

      const result = await service.createObject(mockReq, mockRes, dto);

      expect(result).toBeDefined();
      expect(result.token).toBe('new-access');
      expect(result.refreshToken).toBe('new-grant');
      expect(mockCacheManager.set).toHaveBeenCalledWith(
        'new-access',
        'new-grant',
      );
      expect(mockRes.cookie).toHaveBeenCalledWith('tcjwt', 'new-access', {
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        path: '/',
        maxAge: 3600000,
      });
      expect(mockRes.cookie).toHaveBeenCalledWith('tcsso', 'sso-cookie', {
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        path: '/',
        maxAge: 3600000,
      });
      expect(mockAuthDataStore.put).toHaveBeenCalled();
    });
  });

  describe('verification restrictions', () => {
    const request = { headers: {}, get: () => 'test.com' } as any;
    const response = () => ({ cookie: jest.fn(), redirect: jest.fn() }) as any;

    it.each([undefined, false, 'true', 1])(
      'rejects callback tokens without boolean verification (%s) before cookies/cache',
      async (email_verified) => {
        parseClaimsSpy.mockReturnValue({ userId: 123, email_verified });
        mockAuth0Service.getToken.mockResolvedValue({
          id_token: 'id-token',
          access_token: 'access-token',
          refresh_token: 'refresh',
        });
        const res = response();
        await expect(
          service.getTokenByAuthorizationCode(request, res, {
            code: 'code',
            state: 'state123',
            redirectUrl: 'https://test.com',
          }),
        ).rejects.toMatchObject({
          response: { code: 'EMAIL_VERIFICATION_REQUIRED' },
        });
        expect(res.cookie).not.toHaveBeenCalled();
        expect(mockCacheManager.set).not.toHaveBeenCalled();
        expect(mockUserService.generateSSOToken).not.toHaveBeenCalled();
      },
    );

    it.each([
      { status: 'U', primaryEmailStatusId: 1 },
      { status: 'A', primaryEmailStatusId: 0 },
      { status: 'A' },
    ])(
      'rejects callback and refresh when persisted verification is absent: %j',
      async (user) => {
        mockUserService.findUserById.mockResolvedValue(user);
        mockAuth0Service.getToken.mockResolvedValue({
          id_token: 'id-token',
          access_token: 'access-token',
        });
        mockAuth0Service.refreshToken.mockResolvedValue({
          access_token: 'access-token',
        });
        const res = response();
        await expect(
          service.getTokenByAuthorizationCode(request, res, {
            code: 'code',
            state: 'state123',
            redirectUrl: 'https://test.com',
          }),
        ).rejects.toThrow('Activate your account');
        parseHeaderSpy.mockReturnValue({ alg: 'RS256' });
        await expect(
          service.createObject(request, res, {
            externalToken: 'external',
            refreshToken: 'refresh',
          }),
        ).rejects.toThrow('Activate your account');
        expect(res.cookie).not.toHaveBeenCalled();
        expect(mockAuthDataStore.put).not.toHaveBeenCalled();
        expect(mockPrisma.user.update).not.toHaveBeenCalled();
      },
    );

    it('rejects an external Auth0 token without verification before profile resolution', async () => {
      mockAuth0Service.verifyToken.mockResolvedValue({ email_verified: false });
      await expect(
        service.createObject(request, response(), {
          externalToken: 'external',
        }),
      ).rejects.toThrow('Activate your account');
      expect(mockUserProfileHelper.createProfile).not.toHaveBeenCalled();
      expect(generateJwtSpy).not.toHaveBeenCalled();
    });
  });

  describe('createObjectForm', () => {
    it('should create authorization for valid service account', async () => {
      const form: AuthorizationForm = {
        clientId: 'client1',
        secret: 'secret1',
      };

      mockPrisma.roleAssignment.findMany.mockResolvedValue([]);

      const result = await service.createObjectForm(form);

      expect(result).toBeDefined();
      expect(result.token).toBeDefined();
      expect(mockAuthDataStore.put).toHaveBeenCalled();
    });

    it('should throw UnauthorizedException for invalid service account', async () => {
      const form: AuthorizationForm = {
        clientId: 'invalid',
        secret: 'invalid',
      };

      await expect(service.createObjectForm(form)).rejects.toThrow(
        UnauthorizedException,
      );
    });

    it('should throw error when error occurs while putting auth data store', async () => {
      const form: AuthorizationForm = {
        clientId: 'client1',
        secret: 'secret1',
      };

      mockPrisma.roleAssignment.findMany.mockResolvedValue([]);
      mockAuthDataStore.put.mockRejectedValueOnce(new Error('Store error'));

      await expect(service.createObjectForm(form)).rejects.toThrow(Error);

      expect(mockAuthDataStore.put).toHaveBeenCalled();
    });
  });

  describe('deleteObject', () => {
    it('should directly return if no auth data store cache found', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValueOnce(null);

      await service.deleteObject(targetId, mockReq, mockRes);

      expect(mockAuthDataStore.delete).not.toHaveBeenCalled();
      expect(mockAuth0Service.revokeRefreshToken).not.toHaveBeenCalled();
      for (const name of ['tcjwt', 'tcsso']) {
        expect(mockRes.cookie).toHaveBeenCalledWith(name, '', {
          httpOnly: true,
          secure: true,
          sameSite: 'lax',
          path: '/',
          expires: new Date(0),
        });
      }
    });

    it('should delete authorization and cookies', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValue({
        externalToken: 'ext-token',
        refreshToken: 'refresh-token',
      });

      await service.deleteObject(targetId, mockReq, mockRes);

      expect(mockAuthDataStore.delete).toHaveBeenCalled();
      expect(mockAuth0Service.revokeRefreshToken).toHaveBeenCalled();
      expect(mockRes.cookie).toHaveBeenCalled();
    });

    it('should delete authorization and cookies and ignore revoke token error', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValue({
        externalToken: 'ext-token',
        refreshToken: 'refresh-token',
      });
      mockAuth0Service.revokeRefreshToken.mockRejectedValueOnce(
        new Error('revoke error'),
      );

      await service.deleteObject(targetId, mockReq, mockRes);

      expect(mockAuthDataStore.delete).toHaveBeenCalled();
      expect(mockAuth0Service.revokeRefreshToken).toHaveBeenCalled();
      expect(mockRes.cookie).toHaveBeenCalled();
    });

    it('should throw UnauthorizedException for missing token', async () => {
      const mockReq = { headers: {} } as any;
      const mockRes = {} as any;
      const targetId = '1';

      await expect(
        service.deleteObject(targetId, mockReq, mockRes),
      ).rejects.toThrow(UnauthorizedException);
    });
  });

  describe('getObject', () => {
    it('should throw UnauthorizedException if no authorization header found', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      await expect(service.getObject('', mockReq, mockRes)).rejects.toThrow(
        UnauthorizedException,
      );
    });

    it('should throw UnauthorizedException if token failed to verify', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;

      (CommonUtils.verifyJwtToken as jest.Mock).mockRejectedValueOnce(
        new Error('verified failed'),
      );

      await expect(service.getObject('', mockReq, mockRes)).rejects.toThrow(
        UnauthorizedException,
      );

      expect(mockAuthDataStore.put).not.toHaveBeenCalled();
      expect(mockRes.cookie).not.toHaveBeenCalled();
    });

    it('rejects an expired caller before accessing the stored refresh grant', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      const err = new Error('token expired');
      err.name = 'TokenExpiredError';
      (CommonUtils.verifyJwtToken as jest.Mock).mockRejectedValueOnce(err);

      mockAuthDataStore.get.mockResolvedValue({
        token: 'new-token',
        externalToken: 'ext-token',
        refreshToken: 'refresh-token',
      });

      await expect(
        service.getObject(targetId, mockReq, mockRes),
      ).rejects.toThrow(UnauthorizedException);
      expect(mockAuthDataStore.get).not.toHaveBeenCalled();
      expect(mockRes.cookie).not.toHaveBeenCalled();
    });

    it('should return authorization for valid token', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValue({
        token: 'valid-token',
        externalToken: 'ext-token',
        refreshToken: 'refresh-token',
      });

      const result = await service.getObject(targetId, mockReq, mockRes);

      expect(result).toBeDefined();
      expect(mockAuthDataStore.put).toHaveBeenCalled();
      expect(mockRes.cookie).toHaveBeenCalled();
    });

    it('should throw error if created jwt token is empty', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValue({
        token: 'valid-token',
        externalToken: 'ext-token',
        refreshToken: 'refresh-token',
      });
      (CommonUtils.generateJwt as jest.Mock).mockResolvedValueOnce(null);

      await expect(
        service.getObject(targetId, mockReq, mockRes),
      ).rejects.toThrow(Error);

      expect(mockAuthDataStore.put).not.toHaveBeenCalled();
      expect(mockRes.cookie).not.toHaveBeenCalled();
    });

    it('should throw error if error occurs creating token', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValue({
        token: 'valid-token',
        externalToken: 'ext-token',
        refreshToken: 'refresh-token',
      });
      (CommonUtils.generateJwt as jest.Mock).mockRejectedValueOnce(
        new Error('jwt-error'),
      );

      await expect(
        service.getObject(targetId, mockReq, mockRes),
      ).rejects.toThrow(Error);

      expect(mockAuthDataStore.put).not.toHaveBeenCalled();
      expect(mockRes.cookie).not.toHaveBeenCalled();
    });

    it('updates both cookies and persists the rotated grant before upstream expiry', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValue({
        token: 'valid-token',
        externalToken: 'ext-token',
        refreshToken: 'refresh-token',
      });
      const valid = parseClaimsSpy.getMockImplementation();
      parseClaimsSpy.mockImplementation((token) =>
        token === 'ext-token'
          ? { ...valid(token), exp: Math.floor(Date.now() / 1000) + 10 }
          : valid(token),
      );
      mockAuth0Service.refreshToken.mockResolvedValueOnce({
        id_token: 'id-token',
        refresh_token: 'rotated',
      });

      const result = await service.getObject(targetId, mockReq, mockRes);

      expect(result).toBeDefined();
      expect(mockAuthDataStore.put).toHaveBeenCalledWith(
        expect.objectContaining({
          refreshToken: 'rotated',
          externalToken: 'id-token',
        }),
      );
      expect(mockRes.cookie).toHaveBeenCalledWith('tcjwt', 'id-token', {
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        path: '/',
        maxAge: 3600000,
      });
      expect(mockRes.cookie).toHaveBeenCalledWith('tcsso', 'sso-cookie', {
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        path: '/',
        maxAge: 3600000,
      });
    });

    it('rejects an invalid upstream token when no refresh grant is available', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValue({
        token: 'valid-token',
        externalToken: 'ext-token',
        refreshToken: null,
      });
      const valid = parseClaimsSpy.getMockImplementation();
      parseClaimsSpy.mockImplementation((token) =>
        token === 'ext-token'
          ? { ...valid(token), exp: Math.floor(Date.now() / 1000) + 10 }
          : valid(token),
      );

      mockAuth0Service.verifyToken.mockResolvedValueOnce({});
      await expect(
        service.getObject(targetId, mockReq, mockRes),
      ).rejects.toThrow(Error);

      expect(mockAuthDataStore.put).not.toHaveBeenCalled();
      expect(mockRes.cookie).not.toHaveBeenCalled();
    });

    it('should throw error if failed to refresh token', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValue({
        token: 'valid-token',
        externalToken: 'ext-token',
        refreshToken: 'refresh-token',
      });
      const valid = parseClaimsSpy.getMockImplementation();
      parseClaimsSpy.mockImplementation((token) =>
        token === 'ext-token'
          ? { ...valid(token), exp: Math.floor(Date.now() / 1000) + 10 }
          : valid(token),
      );
      mockAuth0Service.refreshToken.mockRejectedValueOnce(
        new Error('refresh error'),
      );

      await expect(
        service.getObject(targetId, mockReq, mockRes),
      ).rejects.toThrow(Error);

      expect(mockAuthDataStore.put).not.toHaveBeenCalled();
      expect(mockRes.cookie).not.toHaveBeenCalled();
    });

    it('should throw error if refreshed token is empty', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValue({
        token: 'valid-token',
        externalToken: 'ext-token',
        refreshToken: 'refresh-token',
      });
      const valid = parseClaimsSpy.getMockImplementation();
      parseClaimsSpy.mockImplementation((token) =>
        token === 'ext-token'
          ? { ...valid(token), exp: Math.floor(Date.now() / 1000) + 10 }
          : valid(token),
      );
      mockAuth0Service.refreshToken.mockResolvedValueOnce({});

      await expect(
        service.getObject(targetId, mockReq, mockRes),
      ).rejects.toThrow(Error);

      expect(mockAuthDataStore.put).not.toHaveBeenCalled();
      expect(mockRes.cookie).not.toHaveBeenCalled();
    });

    it('should get auth if token is from other domain', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValue({
        token: 'new-token',
        externalToken: 'ext-token',
        refreshToken: 'refresh-token',
      });
      (CommonUtils.parseJWTClaims as jest.Mock).mockImplementation(() => {
        return {
          exp: Math.floor(Date.now() / 1000) + 86400,
          iss: 'https://another-test.com',
        };
      });

      const result = await service.getObject(targetId, mockReq, mockRes);

      expect(result).toBeDefined();
      expect(mockRes.cookie).toHaveBeenCalled();
    });

    it('should pick fields on response', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer valid-token' },
      } as any;
      const mockRes = { cookie: jest.fn() } as any;
      const targetId = '1';
      const fields = 'token,target';

      mockAuthDataStore.get.mockResolvedValue({
        token: 'valid-token',
        externalToken: 'ext-token',
        refreshToken: 'refresh-token',
      });
      (CommonUtils.parseJWTHeader as jest.Mock).mockReturnValueOnce({
        iss: 'https://another-test.com',
      });

      const result = await service.getObject(
        targetId,
        mockReq,
        mockRes,
        fields,
      );

      expect(result).toBeDefined();
      const allKeysValid = Object.keys(result).every((key) =>
        ['token', 'target'].includes(key),
      );
      expect(allKeysValid).toBeTruthy();
      expect(mockAuthDataStore.put).toHaveBeenCalled();
      expect(mockRes.cookie).toHaveBeenCalled();
    });

    it('should throw UnauthorizedException for invalid token', async () => {
      const mockReq = {
        headers: { authorization: 'Bearer invalid-token' },
      } as any;
      const mockRes = {
        cookie: jest.fn(),
      } as any;
      const targetId = '1';

      mockAuthDataStore.get.mockResolvedValue(null);

      await expect(
        service.getObject(targetId, mockReq, mockRes),
      ).rejects.toThrow(UnauthorizedException);
    });
  });

  describe('validateClient', () => {
    it('should validate client with correct credentials', async () => {
      const dto: ValidateClientQueryDto = {
        clientId: 'valid-client',
        redirectUrl: 'https://valid.com',
      };

      mockPrisma.client.findUnique.mockResolvedValue({
        clientId: 'valid-client',
        redirectUri: 'https://valid.com,https://another.com',
      });

      const result = await service.validateClient(dto);

      expect(result).toBe('Valid client');
    });

    it('should throw UnauthorizedException for unknown client', async () => {
      const dto: ValidateClientQueryDto = {
        clientId: 'invalid-client',
        redirectUrl: 'https://valid.com',
      };

      mockPrisma.client.findUnique.mockResolvedValue(null);

      await expect(service.validateClient(dto)).rejects.toThrow(
        UnauthorizedException,
      );
    });

    it('should throw UnauthorizedException if no redirect uri is configured', async () => {
      const dto: ValidateClientQueryDto = {
        clientId: 'invalid-client',
        redirectUrl: 'https://valid.com',
      };

      mockPrisma.client.findUnique.mockResolvedValue({
        clientId: 'valid-client',
        redirectUri: null,
      });

      await expect(service.validateClient(dto)).rejects.toThrow(
        UnauthorizedException,
      );
    });

    it('should throw UnauthorizedException for unregistered URI', async () => {
      const dto: ValidateClientQueryDto = {
        clientId: 'valid-client',
        redirectUrl: 'https://invalid.com',
      };

      mockPrisma.client.findUnique.mockResolvedValue({
        clientId: 'valid-client',
        redirectUri: 'https://valid.com',
      });

      await expect(service.validateClient(dto)).rejects.toThrow(
        UnauthorizedException,
      );
    });
  });
});
