import { z } from 'zod';

/**
 * Shortest password an encrypted key may be exported under. The file can be guessed at offline for as
 * long as someone holds a copy, with no server to slow them down, so it needs more than a login does.
 */
export const MIN_KEY_FILE_PASSWORD = 12;

/** The account's password and, when it has one, a code from its authenticator: asked every time. */
const proof = {
  password: z.string().min(1).max(128),
  code: z
    .string()
    .max(16)
    .transform((s) => s.replace(/\s/g, ''))
    .pipe(z.string().regex(/^\d{6}$/))
    .optional(),
};

/**
 * What to export a key as. The raw key is a request of its own with its own confirmation, never what
 * is left when a field is missing: a request that does not name a format is refused.
 */
export const KeyExportRequestSchema = z.discriminatedUnion('format', [
  z.strictObject({
    format: z.literal('ncryptsec'),
    ...proof,
    filePassword: z.string().min(MIN_KEY_FILE_PASSWORD).max(128),
  }),
  z.strictObject({ format: z.literal('nsec'), ...proof, confirmRaw: z.literal(true) }),
]);
export type KeyExportRequest = z.infer<typeof KeyExportRequestSchema>;

export interface KeyExportStatusDto {
  /** False unless the server runs with ALLOW_KEY_EXPORT=true. */
  enabled: boolean;
  /** True when the account has a second factor, which an export then asks for. */
  needsCode: boolean;
}

export interface KeyExportDto {
  format: KeyExportRequest['format'];
  /** `ncryptsec1...` (NIP-49) or `nsec1...`. */
  key: string;
}
