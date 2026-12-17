import { getClaim, hasVerifiedEmail } from 'tc-core-library-js';
import { CACHE_MANAGER } from '@nestjs/cache-manager';
import {
  BadRequestException,
  ForbiddenException,
  Inject,
  Injectable,
  InternalServerErrorException,
  Logger,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { Request, Response } from 'express';
import { Cache } from 'cache-manager';
import { randomUUID as uuidv4 } from 'node:crypto';
import { format } from 'date-fns-tz';
import { Auth0Service } from '../../shared/auth0/auth0.service';
import {
  Auth0Credential,
  AuthorizationCreateDto,
  AuthorizationForm,
  AuthorizationResponse,
  GetTokenQueryDto,
  ValidateClientQueryDto,
} from '../../dto/authorization/authorization.dto';
import { UserService } from '../user/user.service';
import { CommonUtils } from '../../shared/util/common.utils';
import { AuthDataStore } from './auth-data-store.service';
import { ZendeskAuthPlugin } from './zendesk.service';
import { PRISMA_CLIENT } from '../../shared/prisma/prisma.module';
import { PrismaClient } from '@prisma/client';
import { UserProfileHelper } from './user-profile.helper';
import { ProviderTypes } from '../../core/constant/provider-type.enum';
import { ConfigurationService } from '../../config/configuration.service';
import { AccessTokenSigner } from './access-token-signer.service';
import { Constants } from '../../core/constant/constants';

const tcRedirectDomains = [
  'topcoder-dev.com',
  'topcoder-qa.com',
  'topcoder.com',
];

const AUTH0_STATE_CACHE_PREFIX_KEY: string = 'AUTH0_STATES_CACHE_PREFIX_KEY';

const MAX_COOKIE_EXPIRY_SECONDS = 90 * 24 * 3600; // 90d

/**
 * Attributes shared by every tcjwt/tcsso cookie this service writes or clears.
 * identity-api never reads these cookies back, and they are host-only on the API
 * domain, so browser scripts never need them: HttpOnly keeps tokens away from XSS,
 * Secure keeps them off plain HTTP, and SameSite=Lax withholds them from
 * cross-site subrequests (VAPT 7.15).
 */
const TC_COOKIE_ATTRIBUTES = {
  httpOnly: true,
  secure: true,
  sameSite: 'lax' as const,
  path: '/',
};

const AUTH_REFRESH_LOG_DATE_FORMAT = 'yyyy-MM-dd_HH:mm:ss';

const AUTH_REFRESH_LOG_KEY_PREFIX = 'identity:';
const AUTH_REFRESH_LOG_KEY_DELIM = ',';

type CachedAuthorizationState = {
  callbackUrl?: string;
  redirectUrl: string;
  state: string;
};

@Injectable()
export class AuthorizationService {
  private readonly logger = new Logger(AuthorizationService.name);

  private readonly cookieExpirySeconds: number;

  constructor(
    private readonly config: ConfigurationService,
    @Inject(CACHE_MANAGER) private readonly cacheManager: Cache,
    private readonly auth0: Auth0Service,
    private readonly userService: UserService,
    private readonly authDataStore: AuthDataStore,
    private readonly zendeskPlugin: ZendeskAuthPlugin,
    @Inject(PRISMA_CLIENT)
    private readonly prismaClient: PrismaClient,
    private readonly userProfileHelper: UserProfileHelper,
    private readonly accessTokenSigner: AccessTokenSigner,
  ) {
    this.cookieExpirySeconds =
      this.config.getAuthorizationService().cookieExpirySeconds;
  }

  /**
   * Redirect user to auth0 login page
   * @param req request
   * @param res response
   * @param nextParam next parameter in request
   * @returns void
   */
  async loginRedirect(req: Request, res: Response, nextParam?: string) {
    const referer = req.headers['referer'];
    const requestedRedirect =
      typeof nextParam === 'string'
        ? nextParam
        : typeof referer === 'string'
          ? referer
          : Constants.defaultRedirectUrl;
    const redirectUrl = this.getApprovedRedirectUrl(
      requestedRedirect,
      Constants.defaultRedirectUrl,
    );
    const state = Buffer.from(
      CommonUtils.generateAlphaNumericString(Constants.defaultAuthStateLength),
    ).toString('base64');

    const callbackUrl = this.createCallbackUrl(req, redirectUrl);
    await this.cacheManager.set(AUTH0_STATE_CACHE_PREFIX_KEY + state, {
      redirectUrl,
      state,
      callbackUrl,
    } satisfies CachedAuthorizationState);
    res.redirect(302, this.createAuth0AuthorizeUrl(callbackUrl, state, true));
    return;
  }

  /**
   * Get token by authorization code and redirect url.
   * @param req request
   * @param res response
   * @param dto query dto
   */
  async getTokenByAuthorizationCode(
    req: Request,
    res: Response,
    dto: GetTokenQueryDto,
  ) {
    if (typeof dto?.state !== 'string' || dto.state.trim().length === 0) {
      throw new BadRequestException(
        'The state code should be non-null and non-empty string',
      );
    }
    const redirectUrl = this.getApprovedRedirectUrl(dto.redirectUrl);
    const cachedState = await this.cacheManager.get<
      string | CachedAuthorizationState
    >(AUTH0_STATE_CACHE_PREFIX_KEY + dto.state);
    if (cachedState == null) {
      throw new InternalServerErrorException('The state code is not found.');
    }
    if (
      (typeof cachedState === 'string' && cachedState !== dto.state) ||
      (typeof cachedState === 'object' &&
        (cachedState.state !== dto.state ||
          cachedState.redirectUrl !== redirectUrl))
    ) {
      throw new BadRequestException('Invalid authorization state.');
    }

    const callbackUrl =
      (typeof cachedState === 'object' && cachedState.callbackUrl) ||
      this.createCallbackUrl(req, redirectUrl);
    if (dto.error === 'login_required') {
      res.redirect(this.createAuth0AuthorizeUrl(callbackUrl, dto.state, false));
      return;
    }
    if (typeof dto.code !== 'string' || dto.code.trim().length === 0) {
      throw new BadRequestException(
        'The authorization code should be non-null and non-empty string',
      );
    }

    const credential: Auth0Credential = await this.auth0.getToken(
      dto.code,
      callbackUrl,
    );

    const userId = await this.requireVerifiedTokenUser(credential.id_token);

    await this.cacheManager.set(
      credential.access_token,
      credential.refresh_token,
    );

    credential.refresh_token = null;

    const cookieOptions = this.cookieOptions(credential.id_token, req);
    const token = await this.userService.generateSSOToken(userId);
    res.cookie(Constants.tcJwtCookieName, credential.id_token, cookieOptions);
    res.cookie(Constants.tcSsoCookieName, token, cookieOptions);

    await this.cacheManager.del(AUTH0_STATE_CACHE_PREFIX_KEY + dto.state);
    res.redirect(redirectUrl);
    return credential;
  }

  /**
   * Validates a browser redirect destination against Topcoder-owned hosts.
   * HTTPS is mandatory except for loopback hosts outside production, enabling
   * local development without permitting arbitrary external redirects.
   * @param value Request-derived destination to validate
   * @param fallback Optional trusted fallback used when validation fails
   * @returns A parsed and normalized approved URL
   * @throws BadRequestException when no approved destination is available
   */
  private getApprovedRedirectUrl(value: unknown, fallback?: string): string {
    try {
      if (typeof value !== 'string' || value.length > 2048) {
        throw new Error('Invalid redirect value');
      }
      const parsed = new URL(value);
      const hostname = parsed.hostname.toLowerCase();
      const isLoopback = ['localhost', '127.0.0.1', '::1'].includes(hostname);
      const approvedProtocol =
        parsed.protocol === 'https:' ||
        (parsed.protocol === 'http:' &&
          isLoopback &&
          process.env.NODE_ENV !== 'production');
      if (
        !approvedProtocol ||
        (!this.isTopcoderHostname(hostname) && !isLoopback) ||
        parsed.username ||
        parsed.password
      ) {
        throw new Error('Unapproved redirect value');
      }
      return parsed.toString();
    } catch {
      if (fallback !== undefined && fallback !== value) {
        return this.getApprovedRedirectUrl(fallback);
      }
      throw new BadRequestException('Unregistered URI to redirect');
    }
  }

  /**
   * Checks whether a hostname is an approved root domain or true subdomain.
   * The deployment's configured auth domain is trusted in addition to the
   * standard Topcoder domains so non-production tenants continue to work.
   * @param hostname Hostname to check
   * @returns True only for allowlisted Topcoder domain boundaries
   */
  private isTopcoderHostname(hostname: string): boolean {
    const normalizedHostname = hostname.toLowerCase().replace(/\.$/, '');
    const configuredDomain = this.config.getCommon().authDomain;
    const approvedDomains =
      typeof configuredDomain === 'string' && configuredDomain.length > 0
        ? [...tcRedirectDomains, configuredDomain.toLowerCase()]
        : tcRedirectDomains;
    return approvedDomains.some(
      (domain) =>
        normalizedHostname === domain ||
        normalizedHostname.endsWith(`.${domain}`),
    );
  }

  private createCallbackUrl(req: Request, redirectUrl: string): string {
    const hostname = req.hostname || req.get('host');
    const protocol =
      req.secure || this.isTopcoderHostname(hostname) ? 'https' : 'http';
    const callback = new URL('/v6/authorizations', `${protocol}://${hostname}`);
    callback.searchParams.set('redirectUrl', redirectUrl);
    return callback.toString();
  }

  private createAuth0AuthorizeUrl(
    callbackUrl: string,
    state: string,
    promptNone: boolean,
  ): string {
    const authorize = new URL('/authorize', `https://${this.auth0.domain}`);
    authorize.searchParams.set('client_id', this.auth0.clientId);
    authorize.searchParams.set('redirect_uri', callbackUrl);
    authorize.searchParams.set(
      'audience',
      new URL('/v6', callbackUrl).toString(),
    );
    authorize.searchParams.set('scope', 'openid profile offline_access');
    authorize.searchParams.set('response_type', 'code');
    authorize.searchParams.set('state', state);
    if (promptNone) {
      authorize.searchParams.set('prompt', 'none');
    }
    return authorize.toString();
  }

  /**
   * Create authorization with request param
   * @param req request
   * @param dto request param
   * @returns authorization created
   */
  async createObject(
    req: Request,
    res: Response,
    dto: AuthorizationCreateDto,
  ): Promise<AuthorizationResponse> {
    let auth: AuthorizationResponse = { ...dto };
    if (dto == null) {
      const authCode = this.getAuthorizationParam('Auth0Code', req);
      CommonUtils.validateStringThrow(authCode);
      auth = await this.createAuthorization(authCode, req);
    } else {
      CommonUtils.validateStringThrow(dto.externalToken);
      if (auth.id == null) {
        auth.id = String(CommonUtils.hashCode(auth));
      }
      const header = CommonUtils.parseJWTHeader(auth.externalToken);
      if (header['alg'] === Constants.jwtRs256Algorithm) {
        const refreshToken = dto.refreshToken;
        const cred = await this.auth0.refreshToken(refreshToken);
        const memberToken = cred.id_token ?? cred.access_token;
        const userId = await this.requireVerifiedTokenUser(memberToken);
        auth.refreshToken = cred.refresh_token ?? refreshToken;
        await this.cacheManager.set(cred.access_token, auth.refreshToken);
        if (auth.externalToken !== cred.access_token) {
          await this.cacheManager.del(auth.externalToken);
        }
        auth.externalToken = memberToken;
        auth.token =
          !cred.id_token || this.isMemberAccessToken(cred.access_token, userId)
            ? cred.access_token
            : await this.createMemberJWT(userId);
      } else {
        auth.token = await this.createJWTToken(dto.externalToken);
      }
      auth.target = Constants.defaultTargetId;
    }

    await this.addZendeskInfo(auth);
    await this.updateLastLoginDate(auth);
    await this.processTCCookies(auth, req, res);
    await this.authDataStore.put(auth);
    return auth;
  }

  /**
   * Create object with request form data.
   * @param form request form data
   * @returns AuthorizationResponse
   */
  async createObjectForm(
    form: AuthorizationForm,
  ): Promise<AuthorizationResponse> {
    const serviceAccounts = this.config.getServiceAccounts();
    const account = serviceAccounts.find(
      (t) => t.clientId === form.clientId && t.secret === form.secret,
    );
    if (account == null) {
      throw new UnauthorizedException('Unauthorized');
    }
    let auth = null;
    try {
      auth = await this.createSystemUserAuthorization(account.contextUserId);

      await this.updateLastLoginDate(auth);

      await this.authDataStore.put(auth);
    } catch (error) {
      this.logger.error(error);
      throw new Error(error);
    }
    return auth as AuthorizationResponse;
  }

  /**
   * Delete cookie and auth store.
   * @param targetId target id
   * @param req request
   * @param res response
   */
  async deleteObject(
    targetId: string,
    req: Request,
    res: Response,
  ): Promise<void> {
    const token = this.getAuthorizationParam('Bearer', req);
    if (token == null || token.length === 0) {
      throw new UnauthorizedException('Unauthorized');
    }
    // delete cookie
    this.deleteTCCookies(res);

    const auth = await this.authDataStore.get(token, targetId);
    if (auth == null) {
      return;
    }
    await this.authDataStore.delete(token, targetId);
    if (auth.refreshToken != null) {
      try {
        await this.auth0.revokeRefreshToken(
          auth.externalToken,
          auth.refreshToken,
        );
      } catch (e) {
        this.logger.warn('Failed to revoke refresh token.', e);
      }
    }
    return;
  }

  /**
   * Returns ASP token from given Authorization Bearer header.
   * Bearer can hold either of 2 token, (a) Appirio Service Platform JWT or (b) Auth0 JWT
   * @param targetId target id
   * @param req request
   * @param res response
   * @param fields fields you want in response
   * @return authorization response
   */
  async getObject(
    targetId: string,
    req: Request,
    res: Response,
    fields?: string,
  ): Promise<AuthorizationResponse> {
    const token = this.getAuthorizationParam('Bearer', req);
    if (token == null || token.length === 0) {
      throw new UnauthorizedException('Unauthorized');
    }
    const sameDomain = this.isIssuerSameDomain(token);
    let auth = null;
    if (sameDomain) {
      // verify token
      const verified = await this.verifyJwtToken(token);
      if (!verified) {
        throw new UnauthorizedException('Invalid token');
      }
      auth = await this.authDataStore.renew(
        token,
        targetId,
        async (current) => {
          const expiresAt =
            CommonUtils.parseJWTClaims(current.externalToken).exp * 1000;
          if (current.refreshToken && expiresAt <= Date.now() + 65_000)
            return this.renewAuthorization(current);
          const newToken = await this.createJWTToken(current.externalToken);
          if (!newToken) throw new Error('Failed to create JWT token.');
          return { ...current, token: newToken };
        },
      );
    } else {
      const cred = new Auth0Credential();
      cred.id_token = token;
      cred.token_type = 'Bearer';
      auth = await this.createCredentialAuthorization(cred);
    }

    await this.processTCCookies(auth, req, res);
    // filter result
    if (fields && fields.trim().length > 0) {
      const keys = fields.split(',');
      return CommonUtils.pick(auth, keys);
    }
    return auth as AuthorizationResponse;
  }

  private isMemberAccessToken(token: string, userId: number): boolean {
    // OIDC access tokens can be opaque or lack the browser's identity claims.
    try {
      const claims = CommonUtils.parseJWTClaims(token);
      return (
        hasVerifiedEmail(claims) &&
        Number(getClaim(claims, 'userId')) === userId
      );
    } catch {
      return false;
    }
  }

  private async renewAuthorization(
    auth: AuthorizationResponse,
  ): Promise<AuthorizationResponse> {
    const credential = await this.auth0.refreshToken(auth.refreshToken);
    if (!credential?.id_token)
      throw new UnauthorizedException('Refresh failed');
    const userId = await this.requireVerifiedTokenUser(credential.id_token);
    if (userId !== this.extractUserId(auth)) {
      throw new UnauthorizedException('Refresh session member mismatch');
    }
    return {
      ...auth,
      token: await this.createMemberJWT(userId),
      externalToken: credential.id_token,
      refreshToken: credential.refresh_token ?? auth.refreshToken,
    };
  }

  /**
   * Validate client
   * @param dto query dto
   */
  async validateClient(dto: ValidateClientQueryDto): Promise<string> {
    const client = await this.prismaClient.client.findUnique({
      where: { clientId: dto.clientId },
    });
    if (client == null) {
      throw new UnauthorizedException('Unknown Client ID');
    }
    const allUri = client.redirectUri;
    if (allUri == null || allUri.length === 0) {
      throw new UnauthorizedException('Unregistered URI to redirect');
    }
    const uriList = allUri.split(',');
    if (!uriList.includes(dto.redirectUrl)) {
      throw new UnauthorizedException('Unregistered URI to redirect');
    }
    return 'Valid client';
  }

  /**
   * Check token issuer from same domain
   * @param token access token
   * @returns true if issuer is from same domain
   */
  private isIssuerSameDomain(token: string): boolean {
    const decoded = CommonUtils.parseJWTClaims(token);
    // check iss field and domain
    const issValue = this.accessTokenSigner.getIssuer();
    return decoded['iss']?.toLowerCase() === issValue.toLowerCase();
  }

  /**
   * Verify token
   * @param token access token
   * @returns true if OK
   */
  private async verifyJwtToken(token: string): Promise<boolean> {
    const validIssuers = this.config.getCommon().validIssuers;
    const secret = this.config.getCommon().authSecret;
    try {
      await CommonUtils.verifyJwtToken(token, validIssuers, secret);
    } catch (e) {
      this.logger.warn(`Failed to verify token.`, e);
      return false;
    }
    return true;
  }

  /**
   * Expire the tcjwt/tcsso cookies with the same attributes used to set them, so
   * the browser replaces the stored cookies instead of keeping a "null" value.
   * @param res response
   */
  private deleteTCCookies(res: Response) {
    const expired = { ...TC_COOKIE_ATTRIBUTES, expires: new Date(0) };
    res.cookie(Constants.tcJwtCookieName, '', expired);
    res.cookie(Constants.tcSsoCookieName, '', expired);
  }

  /**
   * Update user's last login date
   * @param auth authorization
   */
  private async updateLastLoginDate(auth: AuthorizationResponse) {
    if (auth == null) {
      throw new Error('auth must be specified.');
    }
    const userId = this.extractUserId(auth);
    if (userId == null) {
      return;
    }
    await this.prismaClient.user.update({
      where: { user_id: userId },
      data: { last_login: new Date() },
    });
  }

  /**
   * Add zendesk jwt to user authorization.
   * @param auth authorization
   */
  private async addZendeskInfo(auth: AuthorizationResponse) {
    if (auth == null) {
      return;
    }
    await this.zendeskPlugin.process(auth);
  }

  /**
   * Set cookie for authorization
   * @param auth authorization
   * @param req request
   * @param res response
   */
  private async processTCCookies(
    auth: AuthorizationResponse,
    req: Request,
    res: Response,
  ) {
    const jwt = auth.externalToken;
    const options = this.cookieOptions(jwt, req);
    const ssoToken =
      auth.token == null
        ? null
        : await this.userService.generateSSOToken(this.extractUserId(auth));
    res.cookie(Constants.tcJwtCookieName, jwt, options);
    if (ssoToken != null)
      res.cookie(Constants.tcSsoCookieName, ssoToken, options);
  }

  private cookieOptions(token: string, req: Request) {
    const rememberMe = Object.entries(req.cookies ?? {}).some(
      ([name, value]) =>
        name.toLowerCase() === Constants.rememberMeFlag &&
        (value === true || value === 'true' || value === '1'),
    );
    const seconds = rememberMe
      ? MAX_COOKIE_EXPIRY_SECONDS
      : this.cookieExpirySeconds;
    const { exp } = CommonUtils.parseJWTClaims(token);
    if (!Number.isFinite(exp) || exp * 1000 <= Date.now())
      throw new UnauthorizedException('Missing or expired cookie token');
    return {
      ...TC_COOKIE_ATTRIBUTES,
      maxAge: Math.max(0, Math.min(seconds * 1000, exp * 1000 - Date.now())),
    };
  }

  /**
   * Create AuthorizationResponse with auth code.
   * @param authCode auth code
   * @param req request
   * @returns AuthorizationResponse
   */
  private async createAuthorization(
    authCode: string,
    req: Request,
  ): Promise<AuthorizationResponse> {
    try {
      const cred = await this.auth0.getToken(
        authCode,
        this.createRedirectURL(req),
      );
      return await this.createCredentialAuthorization(cred);
    } catch (error) {
      this.logger.error('Error to create authorization.', error);
      throw error;
    }
  }

  /**
   * Create AuthorizationResponse with system user id.
   * @param systemUserId system user id
   * @returns AuthorizationResponse
   */
  private async createSystemUserAuthorization(
    systemUserId: string,
  ): Promise<AuthorizationResponse> {
    if (systemUserId == null) {
      throw new Error('systemUserId must be specified.');
    }
    const auth = new AuthorizationResponse();
    auth.id = String(CommonUtils.hashCode(auth));
    const issuer = CommonUtils.createIssuerFor(
      this.config.getCommon().authDomain,
    );
    const currentSeconds = Math.floor(Date.now() / 1000);
    const expSeconds =
      currentSeconds + this.config.getCommon().jwtExpirySeconds;
    await this.requireVerifiedUser(Number(systemUserId));
    const roles = await this.getRoleNames(parseInt(systemUserId));
    const payload = {
      userId: systemUserId,
      emailVerified: true,
      roles,
      iss: issuer,
      iat: currentSeconds,
      exp: expSeconds,
      jti: uuidv4(),
    };
    const token = await this.accessTokenSigner.sign(payload);
    auth.token = token;
    auth.target = Constants.defaultTargetId;
    return auth;
  }

  /**
   * Create AuthorizationResponse with Auth0Credential
   * @param cred Auth0 Credential
   * @returns AuthorizationResponse
   */
  private async createCredentialAuthorization(
    cred: Auth0Credential,
  ): Promise<AuthorizationResponse> {
    const auth0Token = cred.id_token;
    const newToken = await this.createJWTToken(auth0Token);

    const ret = new AuthorizationResponse();
    ret.id = String(CommonUtils.hashCode(ret));
    ret.token = newToken;
    ret.refreshToken = cred.refresh_token;
    ret.externalToken = auth0Token;
    ret.target = Constants.defaultTargetId;
    return ret;
  }

  /**
   * Get redirect url from request header referer.
   * @param req request
   * @returns redirect url
   */
  private createRedirectURL(req: Request) {
    const url = req.originalUrl || req.url;
    const referer = req.headers.referer;

    if (!referer || typeof referer !== 'string' || referer.length === 0) {
      return url;
    }

    try {
      const refererUrl = new URL(referer);
      const currentUrl = new URL(url, `${req.protocol}://${req.get('host')}`);

      return `${refererUrl.protocol}//${currentUrl.host}${currentUrl.pathname}${currentUrl.search}`;
    } catch (e) {
      this.logger.error(
        `Failed to create redirect url. base: ${url}, referer: ${referer}`,
        e,
      );
      return url;
    }
  }

  /**
   * Create jwt token with auth0 token.
   * @param auth0Token auth0 token
   * @returns jwt token
   */
  private async createJWTToken(auth0Token: string): Promise<string> {
    return this.createMemberJWT(await this.getUserId(auth0Token));
  }

  private async createMemberJWT(userId: number): Promise<string> {
    const issuer = CommonUtils.createIssuerFor(
      this.config.getCommon().authDomain,
    );
    const currentSeconds = Math.floor(Date.now() / 1000);
    const expSeconds =
      currentSeconds + this.config.getCommon().jwtExpirySeconds;
    const payload = {
      userId: userId,
      emailVerified: true,
      email: '',
      handle: '',
      roles: [],
      country: '',
      iss: issuer,
      iat: currentSeconds,
      exp: expSeconds,
      jti: uuidv4(),
    };
    if (userId != null) {
      const user = await this.requireVerifiedUser(userId);

      payload.handle = user.handle;
      payload.email = (user as any).primaryEmailAddress;
      payload.roles = await this.getRoleNames(userId);

      await this.storeAuthRefreshLogToCache(userId, user);
    }

    return this.accessTokenSigner.sign(payload);
  }

  /** Checks persisted activation and primary-email state before any session is issued. */
  private async requireVerifiedUser(userId: number) {
    if (!Number.isSafeInteger(userId) || userId <= 0)
      throw new UnauthorizedException('Invalid member identity');
    const user = await this.userService.findUserById(userId);
    if (!user) throw new NotFoundException('User does not exist');
    if (
      user.status !== 'A' ||
      Number((user as any).primaryEmailStatusId) !==
        Constants.verifiedEmailStatus
    ) {
      throw new ForbiddenException({
        code: 'EMAIL_VERIFICATION_REQUIRED',
        message: 'Activate your account before logging in.',
      });
    }
    return user;
  }

  /** Only accepts tokens returned directly by the trusted Auth0 HTTPS exchange/refresh. */
  private async requireVerifiedTokenUser(token: string): Promise<number> {
    const decoded = CommonUtils.parseJWTClaims(token);
    if (!hasVerifiedEmail(decoded)) {
      throw new ForbiddenException({
        code: 'EMAIL_VERIFICATION_REQUIRED',
        message: 'Activate your account before logging in.',
      });
    }
    const memberId = getClaim(decoded, 'userId');
    const userId =
      memberId === undefined ? await this.getUserId(token) : Number(memberId);
    await this.requireVerifiedUser(userId);
    return userId;
  }

  private async storeAuthRefreshLogToCache(userId: number, user) {
    const dateStr = format(new Date(), AUTH_REFRESH_LOG_DATE_FORMAT, {
      timeZone: 'UTC',
    });
    const key =
      AUTH_REFRESH_LOG_KEY_PREFIX +
      userId +
      AUTH_REFRESH_LOG_KEY_DELIM +
      user.handle;
    try {
      await this.cacheManager.set(key, dateStr);
    } catch (error) {
      this.logger.warn('Failed to store auth refresh log.', error);
    }
  }

  private async getRoleNames(userId: number): Promise<string[]> {
    const assignments = await this.prismaClient.roleAssignment.findMany({
      where: {
        subjectId: userId,
        subjectType: Constants.memberSubjectType,
      },
      include: { role: true },
    });
    return assignments.map((t) => t.role.name);
  }

  private async getUserId(auth0Token: string): Promise<number | null> {
    if (auth0Token == null) {
      throw new Error('auth0Token must be specified.');
    }
    // verify token
    const decoded = await this.auth0.verifyToken(auth0Token);
    if (!hasVerifiedEmail(decoded)) {
      throw new ForbiddenException({
        code: 'EMAIL_VERIFICATION_REQUIRED',
        message: 'Activate your account before logging in.',
      });
    }
    const memberId = getClaim(decoded, 'userId');
    if (
      memberId !== undefined &&
      CommonUtils.parseJWTHeader(auth0Token).alg === Constants.jwtRs256Algorithm
    ) {
      const id = Number(memberId);
      if (!Number.isSafeInteger(id) || id <= 0)
        throw new UnauthorizedException('Invalid member identity');
      return id;
    }
    // Fall back to the linked social identity for legacy Auth0 tokens.
    const profile = this.userProfileHelper.createProfile(decoded);
    // check provider type
    const providerType = ProviderTypes[profile.providerType];
    if (providerType == null) {
      throw new UnauthorizedException('Unsupported provider.');
    }

    let userId = null;
    try {
      userId = await this.userProfileHelper.getUserIdByProfile(profile);
    } catch (error) {
      this.logger.error(error);
      throw new Error('Received unexpected data from the remote ID provider.');
    }
    if (userId == null) {
      throw new UnauthorizedException('User is not registered');
    }
    return userId as number;
  }

  /**
   * Get user id from authorization
   * @param auth authorization
   * @returns user id
   */
  private extractUserId(auth: AuthorizationResponse): number | null {
    if (auth == null || auth.token == null || auth.token.trim().length === 0) {
      return null;
    }
    return this.extractUserIdFromToken(auth.token);
  }

  /**
   * Get user id from access token
   * @param token access token
   * @returns user id
   */
  private extractUserIdFromToken(token): number | null {
    try {
      const decoded = CommonUtils.parseJWTClaims(token);
      if ('userId' in decoded) {
        return parseInt(decoded['userId']);
      }
      for (const key of Object.keys(decoded)) {
        if (key.endsWith('userId')) {
          return parseInt(decoded[key]);
        }
      }
      // the user id will be stored in sub field
      // see https://auth0.com/docs/api-auth/tutorials/adoption/scope-custom-claims
      const sub = decoded['sub'] as string;
      if (sub != null) {
        return parseInt(sub.substring(Constants.auth0SubPrefix.length));
      }
    } catch {
      this.logger.error('Failed to extract member ID from JWT.');
    }
    return null;
  }

  /**
   * Get authorization param from request
   * @param type auth type
   * @param req request
   */
  private getAuthorizationParam(type: string, req: Request) {
    const authHeader = req.headers['authorization'];
    if (!CommonUtils.validateString(authHeader)) {
      return null;
    }
    if (!CommonUtils.validateString(type)) {
      return authHeader;
    }
    if (!authHeader.trim().startsWith(type)) {
      return null;
    }
    return authHeader.substring(type.length).trim();
  }
}
