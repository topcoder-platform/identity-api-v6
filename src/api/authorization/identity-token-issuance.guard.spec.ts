import { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { Request, Response } from 'express';
import request from 'supertest';
import { AccessTokenJwksController } from './access-token-jwks.controller';
import { AccessTokenSigner } from './access-token-signer.service';
import { AuthorizationController } from './authorization.controller';
import { AuthorizationService } from './authorization.service';

describe('Identity token issuance routes', () => {
  let app: INestApplication;
  const settings: Record<string, string> = {};
  const redirect = (_req: Request, res: Response) =>
    res.redirect('/callback-test');
  const authorization = {
    createObject: jest.fn().mockResolvedValue({}),
    createObjectForm: jest.fn().mockResolvedValue({}),
    getObject: jest.fn().mockResolvedValue({}),
    validateClient: jest.fn().mockResolvedValue('Valid client'),
    loginRedirect: redirect,
    getTokenByAuthorizationCode: redirect,
  };

  beforeAll(async () => {
    const mod = await Test.createTestingModule({
      controllers: [AccessTokenJwksController, AuthorizationController],
      providers: [
        { provide: ConfigService, useValue: new ConfigService(settings) },
        { provide: AuthorizationService, useValue: authorization },
        {
          provide: AccessTokenSigner,
          useValue: { getJwks: () => ({ keys: [] }) },
        },
      ],
    }).compile();
    app = mod.createNestApplication();
    app.setGlobalPrefix('v6');
    await app.init();
  });

  beforeEach(() => {
    jest.clearAllMocks();
    delete settings.IDENTITY_TOKEN_ISSUANCE_ENABLED;
    settings.IDENTITY_ISSUANCE_ENABLED = 'false';
  });

  afterAll(() => app.close());

  it('rejects both POST formats and the target exchange before service calls', async () => {
    const http = request(app.getHttpServer());
    await http
      .post('/v6/authorizations')
      .type('form')
      .send({ clientId: 'test', secret: 'test' })
      .expect(403);
    await http.post('/v6/authorizations').send({ param: {} }).expect(403);
    await http.get('/v6/authorizations/1?fields=token').expect(403);
    expect(authorization.createObjectForm).not.toHaveBeenCalled();
    expect(authorization.createObject).not.toHaveBeenCalled();
    expect(authorization.getObject).not.toHaveBeenCalled();
  });

  it('preserves static routes, the callback, public keys and logout authentication', async () => {
    const http = request(app.getHttpServer());
    await http.get('/v6/authorizations/login').expect(302);
    await http.get('/v6/authorizations?code=test&state=test').expect(302);
    await http
      .get('/v6/authorizations/validateClient')
      .expect(200, 'Valid client');
    await http
      .get('/v6/authorizations/.well-known/jwks.json')
      .expect(200, { keys: [] });
    await http.delete('/v6/authorizations').expect(401);
    await http.delete('/v6/authorizations/1').expect(401);
  });

  it.each([undefined, 'true'])(
    'uses existing handlers when the flag is %s',
    async (value) => {
      if (value === undefined) delete settings.IDENTITY_ISSUANCE_ENABLED;
      else settings.IDENTITY_ISSUANCE_ENABLED = value;
      const http = request(app.getHttpServer());
      await http
        .post('/v6/authorizations')
        .type('form')
        .send({ clientId: 'test', secret: 'test' })
        .expect(201);
      await http.post('/v6/authorizations').send({ param: {} }).expect(201);
      await http.get('/v6/authorizations/1').expect(200);
      expect(authorization.createObjectForm).toHaveBeenCalledTimes(1);
      expect(authorization.createObject).toHaveBeenCalledTimes(1);
      expect(authorization.getObject).toHaveBeenCalledTimes(1);
    },
  );

  it('honors a legacy disable setting when the new flag is absent', async () => {
    delete settings.IDENTITY_ISSUANCE_ENABLED;
    settings.IDENTITY_TOKEN_ISSUANCE_ENABLED = 'false';
    await request(app.getHttpServer()).get('/v6/authorizations/1').expect(403);
  });

  it('rejects an unrecognized flag value', async () => {
    settings.IDENTITY_ISSUANCE_ENABLED = 'tru';
    await request(app.getHttpServer()).get('/v6/authorizations/1').expect(403);
  });
});
