import {
  createJwtVerifier,
  JwtVerifier,
  verifySignedJwt,
} from 'tc-core-library-js';
import { HttpService } from '@nestjs/axios';
import {
  HttpStatus,
  Injectable,
  InternalServerErrorException,
  Logger,
} from '@nestjs/common';
import { firstValueFrom } from 'rxjs';
import { Auth0Credential } from '../../dto/authorization/authorization.dto';
import { CommonUtils } from '../util/common.utils';
import { ConfigurationService } from '../../config/configuration.service';

@Injectable()
export class Auth0Service {
  private readonly logger: Logger = new Logger(Auth0Service.name);

  private idTokenVerifier: JwtVerifier;
  readonly clientId: string;
  readonly clientSecret: string;
  private readonly nonInteractiveClientId: string;
  private readonly nonInteractiveClientSecret: string;
  readonly domain: string;

  constructor(
    private readonly config: ConfigurationService,
    private readonly httpService: HttpService,
  ) {
    this.clientId = this.config.getAuth0().auth0.clientId;
    this.clientSecret = this.config.getAuth0().auth0.clientSecret;
    this.domain = this.config.getAuth0().auth0.domain;
  }

  /**
   * Get auth0 credential with auth code
   * @param code auth code
   * @param redirectUrl redirect url
   * @returns auth0 credential
   */
  async getToken(code: string, redirectUrl: string): Promise<Auth0Credential> {
    const url = `https://${this.domain}/oauth/token`;
    return await this.postAuth0Request(url, {
      client_id: this.clientId,
      client_secret: this.clientSecret,
      redirect_uri: redirectUrl,
      code,
      grant_type: 'authorization_code',
      scope: 'openid offline_access',
    });
  }

  /**
   * Get the new access token by refresh token.
   * @param refreshToken refresh token
   * @returns auth0 credential with new token
   */
  async refreshToken(refreshToken: string): Promise<Auth0Credential> {
    const url = `https://${this.domain}/oauth/token`;
    return await this.postAuth0Request(url, {
      client_id: this.clientId,
      client_secret: this.clientSecret,
      refresh_token: refreshToken,
      grant_type: 'refresh_token',
    });
  }

  /**
   * Verify token and return decoded if OK.
   * @param auth0Token auth0 token
   * @returns decoded payload
   */
  async verifyToken(auth0Token: string): Promise<Record<string, any>> {
    try {
      if (CommonUtils.parseJWTHeader(auth0Token).alg === 'RS256') {
        this.idTokenVerifier ??= createJwtVerifier({
          issuers: [
            {
              issuer: `https://${this.domain}/`,
              algorithm: 'RS256',
              audience: this.clientId,
            },
          ],
        });
        const claims = await this.idTokenVerifier.verify(auth0Token);
        return claims.isMachine ? {} : claims;
      }
      const secretBuffer = Buffer.from(this.clientSecret, 'base64');

      const decoded = verifySignedJwt(auth0Token, secretBuffer, {
        algorithms: ['HS256'],
        audience: this.clientId,
        issuer: `https://${this.domain}/`,
      });
      return Promise.resolve(decoded as Record<string, any>);
    } catch (error) {
      this.logger.warn('Error parsing auth0 token', error);
      return Promise.resolve({});
    }
  }

  /**
   * Revoke refresh token
   * @param token access token
   * @param refreshToken refresh token
   */
  async revokeRefreshToken(token: string, refreshToken: string) {
    const userId = this.getUserIdFromToken(token);
    const url = `https://${this.domain}/api/users/${userId}/refresh_tokens/${refreshToken}`;
    const response = await firstValueFrom(
      this.httpService.delete(url, {
        headers: {
          Authorization: `Bearer ${token}`,
        },
      }),
    );
    if (response.status !== (HttpStatus.OK as number)) {
      throw new Error(
        `Got unexpected response from remote service. ${response.status}`,
      );
    }
  }

  /**
   * Send POST request to Auth0 and get credentials.
   * @param url url to request.
   * @param params parameters
   * @returns auth0 credential with tokens
   */
  private async postAuth0Request(
    url: string,
    params,
  ): Promise<Auth0Credential> {
    try {
      this.logger.debug(`Sending Auth0 request with url: ${url}`);
      const response = await firstValueFrom(
        this.httpService.post(url, params, { timeout: 15_000 }),
      );
      if (!response.data || response.status !== (HttpStatus.OK as number)) {
        throw new Error(
          `Got unexpected response from remote service. ${response.status}`,
        );
      }
      return response.data as Auth0Credential;
    } catch (error) {
      this.logger.warn('Auth0 token request failed');
      throw new InternalServerErrorException(
        'Got unexpected response from remote service.',
      );
    }
  }

  /**
   * Parse user id from jwt token
   * @param token jwt token
   * @returns user id
   */
  private getUserIdFromToken(token: string) {
    const claims = CommonUtils.parseJWTClaims(token);
    let userId = claims['user_id'];
    if (userId == null) {
      userId = claims['sub'];
    }
    return String(userId);
  }
}
