import { z } from 'zod';
import { Nip46Method } from './nip46.js';

export const PermissionDescriptorSchema = z.object({
  method: Nip46Method,
  kind: z.number().int().nonnegative().optional(),
});
export type PermissionDescriptor = z.infer<typeof PermissionDescriptorSchema>;

/**
 * Conservative default permissions seeded on a newly created connection when neither the client
 * (via the connect request) nor the operator (via the dashboard) supplies an explicit set.
 *
 * Deliberately minimal: only kind-1 notes. The previous default also granted kinds 0/3/4/7, which
 * let any freshly connected client silently rewrite the user's profile (0), overwrite their contact
 * list (3), send arbitrary "encrypted" DMs (4) and post reactions (7) — with no approval step.
 * Everything beyond kind 1 now requires the operator to grant it explicitly (dashboard or connect
 * perms) or an approved pending request. The RPC handler is default-deny, so a connection with no
 * stored permissions can perform no signing/encryption at all.
 */
export const DEFAULT_CONNECTION_PERMISSIONS: readonly PermissionDescriptor[] = [
  { method: 'sign_event', kind: 1 }, // short text note
];

export function parsePermissionString(perm: string): PermissionDescriptor {
  const [method, kindStr] = perm.split(':');
  const parsed = Nip46Method.parse(method);
  return {
    method: parsed,
    kind: kindStr ? parseInt(kindStr, 10) : undefined,
  };
}

export function formatPermission(perm: PermissionDescriptor): string {
  return perm.kind !== undefined ? `${perm.method}:${perm.kind}` : perm.method;
}

export function parsePermissionList(perms: string): PermissionDescriptor[] {
  const results: PermissionDescriptor[] = [];
  for (const s of perms.split(',')) {
    const trimmed = s.trim();
    if (!trimmed) continue;
    try {
      results.push(parsePermissionString(trimmed));
    } catch {
      // skip unknown methods
    }
  }
  return results;
}

export function checkPermission(
  granted: PermissionDescriptor[],
  required: PermissionDescriptor,
): boolean {
  return granted.some(
    (g) => g.method === required.method && (g.kind === undefined || g.kind === required.kind),
  );
}
