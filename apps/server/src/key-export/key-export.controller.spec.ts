import 'reflect-metadata';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { BadRequestException, ForbiddenException } from '@nestjs/common';
import { GUARDS_METADATA, HEADERS_METADATA } from '@nestjs/common/constants.js';
import { KeyExportController } from './key-export.controller.js';
import type { KeyExportService } from './key-export.service.js';
import { JwtAuthGuard } from '../auth/guards/jwt-auth.guard.js';
import { TotpVerifiedGuard } from '../auth/guards/totp-verified.guard.js';

describe('KeyExportController', () => {
  const service = { status: vi.fn(), assertEnabled: vi.fn(), exportKey: vi.fn() };
  const controller = new KeyExportController(service as unknown as KeyExportService);
  const req = { user: { sub: 'user-1' } } as never;

  beforeEach(() => {
    for (const fn of Object.values(service)) fn.mockReset();
  });

  it('needs a full login on every route', () => {
    expect(Reflect.getMetadata(GUARDS_METADATA, KeyExportController)).toEqual([
      JwtAuthGuard,
      TotpVerifiedGuard,
    ]);
  });

  it('tells caches to keep nothing', () => {
    const handler = KeyExportController.prototype.exportKey;
    expect(Reflect.getMetadata(HEADERS_METADATA, handler)).toEqual([
      { name: 'Cache-Control', value: 'no-store' },
    ]);
  });

  it('exports as the account of the session, whatever the body says', async () => {
    const body = { format: 'nsec', password: 'pw', confirmRaw: true };
    await controller.exportKey(req, 'key-1', body);
    expect(service.exportKey).toHaveBeenCalledWith('user-1', 'key-1', body);
    await expect(controller.exportKey(req, 'key-1', { ...body, userId: 'user-2' })).rejects.toThrow(
      BadRequestException,
    );
  });

  it('does not repeat anything of a bad request', async () => {
    const body = { format: 'nsec', password: 'my password', confirmRaw: 'my password' };
    const err = await controller.exportKey(req, 'key-1', body).catch((e: BadRequestException) => e);
    expect(JSON.stringify((err as BadRequestException).getResponse())).not.toContain('my password');
    expect(service.exportKey).not.toHaveBeenCalled();
  });

  it('says that exports are off before it looks at the body', async () => {
    service.assertEnabled.mockImplementation(() => {
      throw new ForbiddenException('off');
    });
    await expect(controller.exportKey(req, 'key-1', {})).rejects.toThrow(ForbiddenException);
  });
});
