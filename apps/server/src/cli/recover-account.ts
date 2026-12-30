/**
 * Lets someone back into their account from the server's own command line. See
 * docs/ACCOUNT-RECOVERY.md. In the container: `./recover-account.sh --user NAME ...`.
 */
import path from 'node:path';
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { text } from 'node:stream/consumers';
import { parseArgs } from 'node:util';
import { config } from 'dotenv';
import { NewPasswordSchema } from '@bunker46/shared-types';
import { PrismaService } from '../prisma/prisma.service.js';
import { recoverAccount } from '../users/account-recovery.js';

const USAGE = `Usage: recover-account --user NAME [--reset-password [--password-stdin]] [--disable-totp]

  --user NAME        the account to recover
  --reset-password   set a new password; you are asked for it, it is never an argument
  --password-stdin   read the new password from standard input instead of asking
  --disable-totp     turn two-factor sign-in off and delete the recovery codes

Every session of the account ends. The use of this command is written to its activity log.
`;

/** A mistake of the caller: shown without a stack trace. */
class UsageError extends Error {}

/** Ask on the terminal without showing what is typed. */
async function askHidden(question: string): Promise<string> {
  process.stderr.write(question);
  const silent = new Writable({ write: (_chunk, _encoding, done) => done() });
  const rl = createInterface({ input: process.stdin, output: silent, terminal: true });
  try {
    return await new Promise<string>((resolve, reject) => {
      const cancel = () => reject(new UsageError('Cancelled; nothing was changed'));
      rl.once('SIGINT', cancel);
      rl.once('close', cancel);
      rl.question('').then(resolve, reject);
    });
  } finally {
    rl.close();
    process.stderr.write('\n');
  }
}

async function readNewPassword(fromStdin: boolean): Promise<string> {
  let password: string;
  if (fromStdin) {
    password = (await text(process.stdin)).replace(/\r?\n$/, '');
  } else {
    if (!process.stdin.isTTY) {
      throw new UsageError('No terminal to ask on: use --password-stdin');
    }
    password = await askHidden('New password: ');
    if ((await askHidden('Same password again: ')) !== password) {
      throw new UsageError('The two passwords differ; nothing was changed');
    }
  }
  if (!NewPasswordSchema.safeParse(password).success) {
    throw new UsageError('The password must have 8 to 128 characters; nothing was changed');
  }
  return password;
}

function parseOptions() {
  try {
    return parseArgs({
      options: {
        user: { type: 'string' },
        'reset-password': { type: 'boolean', default: false },
        'password-stdin': { type: 'boolean', default: false },
        'disable-totp': { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    }).values;
  } catch (err) {
    // The parser's own message repeats the argument, which could be a password put there by mistake.
    throw new UsageError(`Unknown or incomplete argument\n\n${USAGE}`, { cause: err });
  }
}

async function main(): Promise<void> {
  const options = parseOptions();
  if (options.help) {
    process.stdout.write(USAGE);
    return;
  }
  if (!options.user || !(options['reset-password'] || options['disable-totp'])) {
    throw new UsageError(USAGE);
  }
  if (options['password-stdin'] && !options['reset-password']) {
    throw new UsageError('--password-stdin needs --reset-password');
  }

  // The same files in the same order as main.ts, so that both use the same database. A container has
  // its environment already.
  config({ path: [path.resolve('../../.env'), path.resolve('.env')], quiet: true });
  if (!process.env['DATABASE_URL']) {
    throw new UsageError('DATABASE_URL is not set; in the container, use ./recover-account.sh');
  }

  const newPassword = options['reset-password']
    ? await readNewPassword(options['password-stdin'])
    : undefined;

  const prisma = new PrismaService();
  try {
    const account = await recoverAccount(prisma, {
      username: options.user,
      newPassword,
      disableTotp: options['disable-totp'],
    });
    const lines = [
      `Done for ${options.user}:`,
      `- password: ${account.passwordChanged ? 'changed' : 'not changed'}`,
      `- two-factor sign-in: ${account.totpEnabled ? 'on' : 'off'}`,
      `- passkeys that still work: ${account.passkeys}`,
      `- all sessions ended; a page that is open now can work on for up to ${process.env['JWT_EXPIRES_IN'] ?? '15m'}`,
    ];
    process.stdout.write(`${lines.join('\n')}\n`);
  } finally {
    await prisma.$disconnect();
  }
}

main().catch((err: unknown) => {
  if (err instanceof UsageError) process.stderr.write(`${err.message}\n`);
  else process.stderr.write(`Failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 1;
});
