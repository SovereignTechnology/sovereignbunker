<script setup lang="ts">
import { ref, onMounted, computed } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { api } from '@/lib/api';
import { useActivityStream } from '@/composables/useActivityStream';
import { useFormatting } from '@/composables/useFormatting';
import Button from '@/components/ui/Button.vue';
import Card from '@/components/ui/Card.vue';
import Badge from '@/components/ui/Badge.vue';
import PubkeyDisplay from '@/components/PubkeyDisplay.vue';
import { useStore } from '@nanostores/vue';
import {
  GATED_PERMISSION_METHODS,
  MAX_EVENT_KIND,
  grantNeedsConfirmation,
  type PermissionDescriptor,
} from '@bunker46/shared-types';
import { $approvalsCanAsk } from '@/stores/approvals';
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogCancel,
  AlertDialogAction,
} from '@/components/ui/alert-dialog';

const route = useRoute();
const router = useRouter();
const connection = ref<any>(null);
const logs = ref<any[]>([]);
const loading = ref(true);
const logsLoading = ref(false);

// Methods the signer gates behind explicit permission (default-deny). The others
// (connect, ping, get_public_key, switch_relays, logout) are always available.
const GATED_METHODS = GATED_PERMISSION_METHODS;

type Perm = { method: string; kind?: number | null; allowed?: boolean };

// Only the latest reload may apply: an activity-triggered GET that started before a permission change
// must not land after it and bring the old list (and a revoked grant) back.
let latestReload = 0;
onMounted(async () => {
  // The first read takes part in the reload ordering below: a reload that starts while it is
  // pending (an activity event, a reopened stream) and lands first must not be replaced by it.
  const seq = ++latestReload;
  try {
    const [conn, logsRes] = await Promise.all([
      api.get(`/connections/${route.params.id}`),
      api.get<any>(`/connections/${route.params.id}/logs?limit=50`).catch(() => ({ data: [] })),
    ]);
    // Still applied when nothing has landed yet, so a reload that fails cannot leave the page empty.
    if (seq === latestReload || connection.value === null) connection.value = conn;
    logs.value = logsRes.data || [];
  } catch {
    router.push('/connections');
  } finally {
    loading.value = false;
  }
});

const grantedPerms = computed<Perm[]>(() =>
  ((connection.value?.permissions ?? []) as Perm[]).filter((p) => p.allowed),
);
const pendingPerms = computed<Perm[]>(() =>
  ((connection.value?.permissions ?? []) as Perm[]).filter((p) => !p.allowed),
);

function permLabel(p: Perm) {
  return p.kind != null ? `${p.method}:${p.kind}` : p.method;
}

// A method-level grant (no kind) authorizes every kind for that method. The toggle reflects ONLY this
// all-kinds state — a connection that has just kind-scoped grants (e.g. sign_event:1) shows the toggle
// OFF, so the control never overstates what is allowed. The specific kinds appear as chips above.
function isMethodAllKinds(method: string) {
  return grantedPerms.value.some((p) => p.method === method && p.kind == null);
}

const wirePerm = (p: Perm) => ({ method: p.method, ...(p.kind != null ? { kind: p.kind } : {}) });

async function reloadConnection() {
  const seq = ++latestReload;
  const fresh = await api.get<any>(`/connections/${route.params.id}`);
  if (seq === latestReload) connection.value = fresh;
}

/** Why the last permission change failed ('' when it did not): said, not swallowed. */
const permError = ref('');
async function guarded(action: () => Promise<void>) {
  permError.value = '';
  try {
    await action();
  } catch (err) {
    permError.value = err instanceof Error ? err.message : 'Could not change the permissions';
  }
}

// Replace the GRANTED whitelist; the backend preserves any pending requests.
async function setGranted(perms: Perm[]) {
  await guarded(async () => {
    await api.put(`/connections/${route.params.id}/permissions`, {
      permissions: perms.map(wirePerm),
    });
    await reloadConnection();
  });
}

// Grant a method for ALL kinds: replace any kind-scoped grants for this method with a single
// method-level (kindless) grant, which the signer treats as "any kind".
async function grantAllKinds(method: string) {
  await setGranted([...grantedPerms.value.filter((p) => p.method !== method), { method }]);
}

// Remove every grant for this method (both the all-kinds row and any kind-scoped rows).
async function revokeMethod(method: string) {
  await setGranted(grantedPerms.value.filter((p) => p.method !== method));
}

const newKind = ref('');

// Grant a single specific event kind (e.g. sign_event:30078) typed by the operator. No-op on an
// invalid number or a kind that is already granted (either specifically or via an all-kinds grant).
async function grantKind(method: string, kindStr: string | number) {
  // Digits only, and an event kind is 16 bits: parseInt would read "1e3" as 1 and "3000000000" as a
  // kind the server (and the database) cannot take. A number input hands v-model a number, not text.
  const text = String(kindStr).trim();
  const kind = Number(text);
  if (!/^\d{1,5}$/.test(text) || kind > MAX_EVENT_KIND) {
    permError.value = `A kind is a whole number from 0 to ${MAX_EVENT_KIND}`;
    return;
  }
  const alreadyGranted = grantedPerms.value.some(
    (p) => p.method === method && (p.kind == null || p.kind === kind),
  );
  if (alreadyGranted) {
    newKind.value = '';
    return;
  }
  permError.value = '';
  await setGranted([...grantedPerms.value, { method, kind }]);
  // Kept when it failed, so the operator can see what was refused and fix it.
  if (!permError.value) newKind.value = '';
}

async function revokePerm(perm: Perm) {
  await setGranted(grantedPerms.value.filter((p) => permLabel(p) !== permLabel(perm)));
}

async function grantAll() {
  await setGranted(GATED_METHODS.map((m) => ({ method: m })));
}

async function revokeAll() {
  await setGranted([]);
}

/** The request whose approval is waiting for its second, confirming click. */
const confirmingPerm = ref('');
/** Rows are filed by the client, so a wide one (see grantNeedsConfirmation) is never one click. */
const needsConfirm = (perm: Perm) =>
  grantNeedsConfirmation({
    method: perm.method as PermissionDescriptor['method'],
    kind: perm.kind ?? undefined,
  });

async function approvePerm(perm: Perm) {
  const confirm = needsConfirm(perm);
  if (confirm && confirmingPerm.value !== permLabel(perm)) {
    confirmingPerm.value = permLabel(perm);
    return;
  }
  confirmingPerm.value = '';
  await guarded(async () => {
    await api.post(`/connections/${route.params.id}/permissions/approve`, {
      permissions: [wirePerm(perm)],
      ...(confirm ? { confirm: true } : {}),
    });
    await reloadConnection();
  });
}

async function denyPerm(perm: Perm) {
  confirmingPerm.value = '';
  await guarded(async () => {
    await api.post(`/connections/${route.params.id}/permissions/deny`, {
      permissions: [wirePerm(perm)],
    });
    await reloadConnection();
  });
}

/** Said after "Approve all" when some requests were left for a deliberate, per-row approval. */
const approveAllNote = ref('');

async function approveAllPending() {
  approveAllNote.value = '';
  confirmingPerm.value = '';
  await guarded(async () => {
    const res = await api.post<{ approved?: number; needConfirmation?: number }>(
      `/connections/${route.params.id}/permissions/approve-all`,
    );
    const left = res?.needConfirmation ?? 0;
    if (left > 0) {
      approveAllNote.value = `${left} request${left > 1 ? 's' : ''} for a wide permission (a login, a profile, an encrypt or decrypt, ...) ${left > 1 ? 'were' : 'was'} not approved: approve each one yourself.`;
    }
    await reloadConnection();
  });
}

async function denyAllPending() {
  approveAllNote.value = '';
  confirmingPerm.value = '';
  await guarded(async () => {
    await api.post(`/connections/${route.params.id}/permissions/deny-all`);
    await reloadConnection();
  });
}

// Hold a request this connection has no permission for until the operator decides (ASK), or refuse
// it at once (DENY). Turning ASK off answers anything being held right now.
async function setApprovalMode(mode: 'DENY' | 'ASK') {
  if (!connection.value || connection.value.approvalMode === mode) return;
  modeError.value = '';
  try {
    await api.patch(`/connections/${route.params.id}/approval-mode`, { mode });
    connection.value.approvalMode = mode;
  } catch (err) {
    modeError.value = err instanceof Error ? err.message : 'Could not change the mode';
  }
}
const modeError = ref('');
/** False when the server has no PUBLIC_BASE_URL: asking cannot be turned on (it can be turned off). */
const canAsk = useStore($approvalsCanAsk);

// Pending requests and held requests arrive while the page is open: refetch on every activity event.
useActivityStream(() => {
  reloadConnection().catch(() => undefined);
});

async function toggleLogging() {
  if (!connection.value) return;
  const newVal = !connection.value.loggingEnabled;
  await api.patch(`/connections/${route.params.id}/logging`, { enabled: newVal });
  connection.value.loggingEnabled = newVal;
}

async function revokeConnection() {
  if (!connection.value) return;
  await api.patch(`/connections/${route.params.id}/status`, { status: 'REVOKED' });
  connection.value.status = 'REVOKED';
  connection.value.loggedOutAt = null;
}

async function reactivateConnection() {
  if (!connection.value) return;
  await api.patch(`/connections/${route.params.id}/status`, { status: 'ACTIVE' });
  connection.value.status = 'ACTIVE';
  connection.value.loggedOutAt = null;
}

/** The app ended the session itself (NIP-46 logout), as opposed to a revoke by the operator. */
const loggedOut = computed(
  () => connection.value?.status === 'REVOKED' && !!connection.value.loggedOutAt,
);

const deleteConfirmOpen = ref(false);
const deleting = ref(false);

function promptDeleteConnection() {
  deleteConfirmOpen.value = true;
}

async function confirmDeleteConnection() {
  deleting.value = true;
  try {
    await api.delete(`/connections/${route.params.id}`);
    router.push('/connections');
  } finally {
    deleting.value = false;
    deleteConfirmOpen.value = false;
  }
}

async function refreshLogs() {
  logsLoading.value = true;
  try {
    const res = await api.get<any>(`/connections/${route.params.id}/logs?limit=50`);
    logs.value = res.data || [];
  } catch {
    /* ignore */
  } finally {
    logsLoading.value = false;
  }
}

const methodCounts = computed(() => {
  const counts: Record<string, number> = {};
  for (const log of logs.value) {
    const key = log.eventKind != null ? `${log.method}:${log.eventKind}` : log.method;
    counts[key] = (counts[key] || 0) + 1;
  }
  return Object.entries(counts).sort((a, b) => b[1] - a[1]);
});

function statusVariant(status: string) {
  switch (status) {
    case 'ACTIVE':
      return 'success' as const;
    case 'REVOKED':
      return 'destructive' as const;
    default:
      return 'secondary' as const;
  }
}

function resultVariant(result: string) {
  switch (result) {
    case 'APPROVED':
      return 'success' as const;
    case 'ERROR':
      return 'destructive' as const;
    case 'DENIED':
      return 'destructive' as const;
    default:
      return 'secondary' as const;
  }
}

const { formatDateTime } = useFormatting();
function formatTime(ts: string) {
  return formatDateTime(ts);
}
</script>

<template>
  <div v-if="loading" class="text-muted-foreground">Loading...</div>

  <div v-else-if="connection">
    <div class="flex items-center gap-3 mb-6">
      <button
        class="text-muted-foreground hover:text-foreground cursor-pointer"
        @click="router.push('/connections')"
      >
        ← Back
      </button>
    </div>

    <div class="flex flex-col sm:flex-row items-start gap-4 mb-8">
      <div v-if="connection.logoUrl" class="w-16 h-16 rounded-xl bg-muted overflow-hidden shrink-0">
        <img :src="connection.logoUrl" :alt="connection.name" class="w-full h-full object-cover" />
      </div>
      <div
        v-else
        class="w-16 h-16 rounded-xl bg-primary/10 flex items-center justify-center shrink-0"
      >
        <span class="text-primary font-bold text-2xl">{{
          connection.name.charAt(0).toUpperCase()
        }}</span>
      </div>

      <div class="flex-1">
        <div class="flex items-center gap-3 flex-wrap">
          <h1 class="text-2xl font-bold">
            {{ connection.name }}
          </h1>
          <Badge v-if="loggedOut" variant="secondary"> LOGGED OUT </Badge>
          <Badge v-else :variant="statusVariant(connection.status)">
            {{ connection.status }}
          </Badge>
        </div>
        <p v-if="loggedOut" class="text-sm mt-1" data-testid="logged-out">
          Logged out by the app on {{ formatTime(connection.loggedOutAt) }}. It can do nothing more
          here. To use it again, connect it with a new link.
        </p>
        <p class="text-sm text-muted-foreground mt-1">
          Client: <PubkeyDisplay :pubkey="connection.clientPubkey" />
        </p>
        <p class="text-sm text-muted-foreground">
          Key: {{ connection.nsecKey?.label }}
          <template v-if="connection.nsecKey?.publicKey">
            (<PubkeyDisplay :pubkey="connection.nsecKey.publicKey" :truncate="true" />)
          </template>
        </p>
        <p v-if="connection.lastActivity" class="text-xs text-muted-foreground mt-1">
          Last activity: {{ formatTime(connection.lastActivity) }}
        </p>
      </div>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <!-- Permissions -->
      <Card>
        <div class="flex items-center justify-between mb-4">
          <h2 class="text-lg font-semibold">Permissions</h2>
          <div class="flex gap-2">
            <button
              class="text-xs text-muted-foreground hover:text-foreground cursor-pointer"
              @click="grantAll"
            >
              Grant all
            </button>
            <button
              v-if="grantedPerms.length"
              class="text-xs text-muted-foreground hover:text-foreground cursor-pointer"
              @click="revokeAll"
            >
              Revoke all
            </button>
          </div>
        </div>

        <p
          v-if="permError"
          class="mb-3 text-xs text-destructive"
          role="alert"
          data-testid="perm-error"
        >
          {{ permError }}
        </p>

        <!-- Pending requests awaiting operator approval -->
        <div
          v-if="pendingPerms.length"
          class="mb-4 p-3 rounded-lg bg-amber-500/10 border border-amber-500/30"
        >
          <div class="flex items-center justify-between mb-2">
            <p class="text-sm font-medium text-amber-600 dark:text-amber-400">
              {{ pendingPerms.length }} permission request{{ pendingPerms.length > 1 ? 's' : '' }}
              awaiting approval
            </p>
            <div class="flex gap-2">
              <button
                class="text-xs text-primary hover:underline cursor-pointer"
                data-testid="approve-all"
                @click="approveAllPending"
              >
                Approve all
              </button>
              <button
                class="text-xs text-destructive hover:underline cursor-pointer"
                @click="denyAllPending"
              >
                Deny all
              </button>
            </div>
          </div>
          <p
            v-if="approveAllNote"
            class="text-xs text-amber-600 dark:text-amber-400 mb-2"
            data-testid="approve-all-note"
          >
            {{ approveAllNote }}
          </p>
          <div class="space-y-1">
            <div v-for="perm in pendingPerms" :key="permLabel(perm)" class="py-1">
              <div class="flex items-center justify-between">
                <span class="text-sm font-mono">
                  {{ permLabel(perm) }}
                  <span
                    v-if="needsConfirm(perm)"
                    class="ml-1 text-xs font-sans text-amber-600 dark:text-amber-400"
                    >needs your confirmation</span
                  >
                </span>
                <div class="flex gap-1">
                  <button
                    class="text-xs px-2 py-1 rounded bg-primary/10 text-primary hover:bg-primary/20 cursor-pointer"
                    data-testid="approve-perm"
                    @click="approvePerm(perm)"
                  >
                    {{ confirmingPerm === permLabel(perm) ? 'Yes, approve for good' : 'Approve' }}
                  </button>
                  <button
                    class="text-xs px-2 py-1 rounded bg-destructive/10 text-destructive hover:bg-destructive/20 cursor-pointer"
                    @click="denyPerm(perm)"
                  >
                    Deny
                  </button>
                </div>
              </div>
              <p
                v-if="confirmingPerm === permLabel(perm)"
                class="mt-1 text-xs text-destructive"
                data-testid="approve-perm-warning"
              >
                Approving {{ permLabel(perm) }} is permanent and wide: this app asked for it, and it
                will not be asked about it again. Click again to confirm.
              </p>
            </div>
          </div>
        </div>

        <div class="mb-4 p-3 rounded-lg bg-blue-500/10 border border-blue-500/30">
          <p class="text-sm font-medium text-blue-600 dark:text-blue-400">Default-deny</p>
          <p class="text-xs text-muted-foreground mt-1">
            Only the granted permissions below are enforced. <span class="font-mono">connect</span>,
            <span class="font-mono">ping</span>, <span class="font-mono">get_public_key</span>,
            <span class="font-mono">switch_relays</span> and
            <span class="font-mono">logout</span> are always available.
          </p>
        </div>

        <!-- Granted permissions -->
        <div v-if="grantedPerms.length" class="mb-4">
          <p class="text-xs text-muted-foreground mb-2">Granted</p>
          <div class="flex flex-wrap gap-2">
            <span
              v-for="perm in grantedPerms"
              :key="permLabel(perm)"
              class="inline-flex items-center gap-1 text-xs font-mono px-2 py-1 rounded bg-primary/10 text-primary"
            >
              {{ permLabel(perm) }}
              <button
                class="hover:text-destructive cursor-pointer"
                title="Revoke"
                @click="revokePerm(perm)"
              >
                ×
              </button>
            </span>
          </div>
        </div>
        <p v-else class="mb-4 text-sm text-muted-foreground">
          No permissions granted — this connection can only use connect, ping, get_public_key,
          switch_relays and logout.
        </p>

        <!-- Quick toggle for the gated capability methods. The toggle grants the method for ALL kinds
             (method-level); per-kind grants for sign_event are added via the input below. -->
        <div class="space-y-1">
          <p class="text-xs text-muted-foreground mb-1">Allow all kinds</p>
          <div
            v-for="method in GATED_METHODS"
            :key="method"
            class="flex items-center justify-between py-2 border-b border-border/50 last:border-0"
          >
            <span class="text-sm font-mono">{{ method }}</span>
            <button
              :class="[
                'w-12 h-6 rounded-full transition-colors cursor-pointer relative',
                isMethodAllKinds(method) ? 'bg-primary' : 'bg-muted',
              ]"
              :title="isMethodAllKinds(method) ? 'Revoke (all kinds)' : 'Allow all kinds'"
              @click="isMethodAllKinds(method) ? revokeMethod(method) : grantAllKinds(method)"
            >
              <span
                :class="[
                  'absolute top-0.5 w-5 h-5 rounded-full bg-white transition-transform',
                  isMethodAllKinds(method) ? 'left-6' : 'left-0.5',
                ]"
              />
            </button>
          </div>
        </div>

        <!-- Grant a single specific sign_event kind (e.g. 30078 for app data) without allowing all kinds. -->
        <div class="mt-4 pt-3 border-t border-border/50">
          <p class="text-xs text-muted-foreground mb-2">Allow a specific sign_event kind</p>
          <div class="flex items-center gap-2">
            <input
              v-model="newKind"
              type="number"
              min="0"
              inputmode="numeric"
              placeholder="kind, e.g. 30078"
              class="flex-1 h-9 rounded-md border border-border bg-background px-3 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-primary/40"
              @keyup.enter="grantKind('sign_event', newKind)"
            />
            <button
              class="h-9 px-3 rounded-md bg-primary/10 text-primary text-sm hover:bg-primary/20 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
              :disabled="String(newKind).trim() === ''"
              @click="grantKind('sign_event', newKind)"
            >
              Add kind
            </button>
          </div>
        </div>
      </Card>

      <div class="space-y-6">
        <!-- Activity summary -->
        <Card>
          <div class="flex items-center justify-between mb-4">
            <h2 class="text-lg font-semibold">Recent Activity</h2>
            <button
              class="text-xs text-primary hover:underline cursor-pointer"
              @click="refreshLogs"
            >
              {{ logsLoading ? 'Loading...' : 'Refresh' }}
            </button>
          </div>

          <div v-if="logs.length === 0" class="text-sm text-muted-foreground">
            No activity recorded yet.
          </div>

          <div v-else>
            <div v-if="methodCounts.length > 0" class="mb-4">
              <p class="text-xs text-muted-foreground mb-2">
                Methods used ({{ logs.length }} total requests):
              </p>
              <div class="flex flex-wrap gap-2">
                <Badge v-for="[method, count] in methodCounts" :key="method" variant="secondary">
                  {{ method }} × {{ count }}
                </Badge>
              </div>
            </div>

            <div class="max-h-64 overflow-y-auto space-y-1">
              <div
                v-for="log in logs.slice(0, 20)"
                :key="log.id"
                class="flex items-center justify-between text-xs py-1.5 border-b border-border/30 last:border-0"
              >
                <div class="flex items-center gap-2">
                  <Badge :variant="resultVariant(log.result)" class="text-[10px]">
                    {{ log.result }}
                  </Badge>
                  <span class="font-mono">
                    {{ log.method }}{{ log.eventKind != null ? `:${log.eventKind}` : '' }}
                  </span>
                </div>
                <span class="text-muted-foreground">
                  {{ formatTime(log.createdAt) }}
                </span>
              </div>
            </div>

            <router-link
              v-if="logs.length > 20"
              :to="`/connections/${connection.id}/logs`"
              class="block text-sm text-primary hover:underline mt-3"
            >
              View all {{ logs.length }}+ logs →
            </router-link>
          </div>
        </Card>

        <!-- Relays -->
        <Card>
          <h2 class="text-lg font-semibold mb-4">Relays</h2>
          <div v-if="connection.relays.length === 0" class="text-sm text-muted-foreground">
            Using default relays
          </div>
          <div v-else class="space-y-1">
            <div
              v-for="relay in connection.relays"
              :key="relay"
              class="text-sm font-mono text-muted-foreground"
            >
              {{ relay }}
            </div>
          </div>
        </Card>

        <!-- Options -->
        <Card>
          <h2 class="text-lg font-semibold mb-4">Options</h2>
          <div class="space-y-4">
            <div>
              <div class="flex items-center justify-between gap-4">
                <div>
                  <div class="font-medium text-sm">Ask me instead of refusing</div>
                  <div class="text-xs text-muted-foreground">
                    When this app needs something it has no permission for, it waits for your answer
                    on the
                    <router-link to="/approvals" class="text-primary hover:underline">
                      Approvals
                    </router-link>
                    page instead of being refused. Only for apps that can wait (a NIP-46
                    <code class="font-mono">auth_url</code> reply, as BIES does).
                  </div>
                </div>
                <button
                  type="button"
                  data-testid="approval-mode-toggle"
                  aria-label="Ask me instead of refusing"
                  :aria-pressed="connection.approvalMode === 'ASK'"
                  :disabled="!canAsk && connection.approvalMode !== 'ASK'"
                  :class="[
                    'w-12 h-6 rounded-full transition-colors cursor-pointer relative shrink-0 disabled:opacity-50 disabled:cursor-not-allowed',
                    connection.approvalMode === 'ASK' ? 'bg-primary' : 'bg-muted',
                  ]"
                  @click="setApprovalMode(connection.approvalMode === 'ASK' ? 'DENY' : 'ASK')"
                >
                  <span
                    :class="[
                      'absolute top-0.5 w-5 h-5 rounded-full bg-white transition-transform',
                      connection.approvalMode === 'ASK' ? 'left-6' : 'left-0.5',
                    ]"
                  />
                </button>
              </div>
              <p
                v-if="!canAsk && connection.approvalMode !== 'ASK'"
                class="text-xs text-destructive mt-1"
                data-testid="ask-unavailable"
              >
                Not available: this server has no <code class="font-mono">PUBLIC_BASE_URL</code>, so
                an app could not be told where to approve.
              </p>
              <p v-if="modeError" class="text-xs text-destructive mt-1" role="alert">
                {{ modeError }}
              </p>
            </div>
            <div class="flex items-center justify-between">
              <div>
                <div class="font-medium text-sm">Detailed Logging</div>
                <div class="text-xs text-muted-foreground">
                  Log all RPC calls for this connection
                </div>
              </div>
              <button
                :class="[
                  'w-12 h-6 rounded-full transition-colors cursor-pointer relative',
                  connection.loggingEnabled ? 'bg-primary' : 'bg-muted',
                ]"
                @click="toggleLogging"
              >
                <span
                  :class="[
                    'absolute top-0.5 w-5 h-5 rounded-full bg-white transition-transform',
                    connection.loggingEnabled ? 'left-6' : 'left-0.5',
                  ]"
                />
              </button>
            </div>
          </div>
        </Card>

        <!-- Danger -->
        <Card>
          <h2 class="text-lg font-semibold mb-4">Danger Zone</h2>
          <div class="space-y-3">
            <Button
              v-if="connection.status === 'ACTIVE'"
              variant="outline"
              class="w-full"
              @click="revokeConnection"
            >
              Revoke Connection
            </Button>
            <Button
              v-if="connection.status === 'REVOKED'"
              variant="outline"
              class="w-full"
              @click="reactivateConnection"
            >
              Reactivate Connection
            </Button>
            <Button variant="destructive" class="w-full" @click="promptDeleteConnection">
              Delete Connection
            </Button>
          </div>
        </Card>
      </div>
    </div>
  </div>

  <!-- Delete connection confirmation dialog -->
  <AlertDialog v-model:open="deleteConfirmOpen">
    <AlertDialogContent>
      <AlertDialogHeader>
        <AlertDialogTitle>Delete connection?</AlertDialogTitle>
        <AlertDialogDescription>
          This action cannot be undone. The connection will be permanently deleted.
        </AlertDialogDescription>
      </AlertDialogHeader>
      <AlertDialogFooter>
        <AlertDialogCancel>Cancel</AlertDialogCancel>
        <AlertDialogAction variant="destructive" @click.prevent="confirmDeleteConnection">
          {{ deleting ? 'Deleting…' : 'Delete' }}
        </AlertDialogAction>
      </AlertDialogFooter>
    </AlertDialogContent>
  </AlertDialog>
</template>
