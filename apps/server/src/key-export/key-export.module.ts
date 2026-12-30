import { Module } from '@nestjs/common';
import { KEY_EXPORT_ENABLED_INJECTION_TOKEN, serverEnvSchema } from '@bunker46/config';
import { AuthModule } from '../auth/auth.module.js';
import { UsersModule } from '../users/users.module.js';
import { EventsModule } from '../events/events.module.js';
import { EncryptionService } from '../common/crypto/encryption.service.js';
import { KeyExportController } from './key-export.controller.js';
import { KeyExportService } from './key-export.service.js';

@Module({
  imports: [AuthModule, UsersModule, EventsModule],
  controllers: [KeyExportController],
  providers: [
    KeyExportService,
    EncryptionService,
    {
      provide: KEY_EXPORT_ENABLED_INJECTION_TOKEN,
      useFactory: () => serverEnvSchema.parse(process.env).ALLOW_KEY_EXPORT,
    },
  ],
})
export class KeyExportModule {}
