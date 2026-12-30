import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Header,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import {
  KeyExportRequestSchema,
  type KeyExportDto,
  type KeyExportStatusDto,
} from '@bunker46/shared-types';
import type { FastifyRequest } from 'fastify';
import { JwtAuthGuard } from '../auth/guards/jwt-auth.guard.js';
import { TotpVerifiedGuard } from '../auth/guards/totp-verified.guard.js';
import { AuthThrottle } from '../common/throttle/throttlers.js';
import { KeyExportService } from './key-export.service.js';

type AuthReq = FastifyRequest & { user: { sub: string } };

@ApiTags('key-export')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard, TotpVerifiedGuard)
@Controller('api/key-export')
export class KeyExportController {
  constructor(private readonly keyExport: KeyExportService) {}

  @Get()
  async getStatus(@Req() req: AuthReq): Promise<KeyExportStatusDto> {
    return this.keyExport.status(req.user.sub);
  }

  @Post(':keyId')
  @AuthThrottle()
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  async exportKey(
    @Req() req: AuthReq,
    @Param('keyId') keyId: string,
    @Body() body: unknown,
  ): Promise<KeyExportDto> {
    this.keyExport.assertEnabled();
    const parsed = KeyExportRequestSchema.safeParse(body);
    // A fixed text: the body holds passwords, and nothing of it may come back or reach a log.
    if (!parsed.success) throw new BadRequestException('Invalid export request');
    return this.keyExport.exportKey(req.user.sub, keyId, parsed.data);
  }
}
