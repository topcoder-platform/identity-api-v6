import { Decimal } from '@prisma/client/runtime/client';
import {
  sanitizeForLogging,
  sanitizeUrlForLogging,
} from './log-sanitizer.util';

describe('log sanitizer', () => {
  it('redacts reset tokens, activation codes and auth headers', () => {
    const out = sanitizeForLogging({
      payload: {
        data: { token: 'reset-token', user: { activation_code: '123456' } },
      },
      activationCode: '654321',
      headers: { authorization: 'Bearer abc' },
    });
    const text = JSON.stringify(out);
    expect(text).not.toContain('reset-token');
    expect(text).not.toContain('123456');
    expect(text).not.toContain('654321');
    expect(text).not.toContain('Bearer abc');
  });

  it('keeps toJSON output for values such as Decimal', () => {
    expect(sanitizeForLogging({ user_id: new Decimal(1001) })).toEqual({
      user_id: '1001',
    });
  });

  it('redacts secret query parameters in URLs', () => {
    expect(
      sanitizeUrlForLogging(
        '/v6/users/email-change/verify?code=abc.def&token=xyz&handle=bob',
      ),
    ).toBe(
      '/v6/users/email-change/verify?code=[REDACTED]&token=[REDACTED]&handle=bob',
    );
  });

  it('redacts Auth0 reset tickets', () => {
    expect(
      sanitizeUrlForLogging('/v6/users/resetPassword?ticket=Bq7dF1Xq&x=1'),
    ).toBe('/v6/users/resetPassword?ticket=[REDACTED]&x=1');
  });

  it('leaves URLs without secrets unchanged', () => {
    expect(sanitizeUrlForLogging('/v6/users/resetToken?handle=bob')).toBe(
      '/v6/users/resetToken?handle=bob',
    );
    expect(sanitizeUrlForLogging('/v6/users/1001')).toBe('/v6/users/1001');
    expect(sanitizeUrlForLogging(undefined)).toBe('');
  });
});
