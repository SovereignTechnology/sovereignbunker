import { Injectable } from '@nestjs/common';
import { generateSecret, generateURI, verifySync } from 'otplib';
import { EncryptionService } from '../common/crypto/encryption.service.js';
import { UsersService } from '../users/users.service.js';
import * as QRCode from 'qrcode';

@Injectable()
export class TotpService {
  constructor(
    private readonly encryption: EncryptionService,
    private readonly usersService: UsersService,
  ) {}

  generateSecret(): string {
    return generateSecret();
  }

  generateOtpauthUrl(secret: string, username: string): string {
    return generateURI({ issuer: 'Bunker46', label: username, secret });
  }

  async generateQrDataUrl(otpauthUrl: string): Promise<string> {
    return QRCode.toDataURL(otpauthUrl);
  }

  verifyToken(encryptedSecret: string, token: string, userId?: string): boolean {
    const secret = this.encryption.decryptFor('totp', encryptedSecret);
    const result = verifySync({ token, secret });
    if (result.valid && userId && this.encryption.needsRewrite('totp', encryptedSecret)) {
      // Opportunistically move pre-split ciphertext onto the TOTP key (v3).
      this.usersService
        .updateTotpSecret(userId, encryptedSecret, this.encryption.encryptFor('totp', secret))
        .catch(() => undefined);
    }
    return result.valid;
  }

  async enableTotp(userId: string, secret: string, recoveryCodeHashes: string[]) {
    const encryptedSecret = this.encryption.encryptFor('totp', secret);
    await this.usersService.enableTotp(userId, encryptedSecret, recoveryCodeHashes);
  }
}
