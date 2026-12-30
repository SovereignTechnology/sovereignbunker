<script setup lang="ts">
import { ref, watch, onMounted, computed } from 'vue';
import { useActivityStream } from '@/composables/useActivityStream';
import { useStore } from '@nanostores/vue';
import { useRouter, useRoute } from 'vue-router';
import { Link2, KeyRound, Plug, Lock, Search } from '@lucide/vue';
import { api } from '@/lib/api';
import { useUiStore } from '@/stores/ui';
import { $approvalsCanAsk } from '@/stores/approvals';
import { useFormatting } from '@/composables/useFormatting';
import Button from '@/components/ui/Button.vue';
import Card from '@/components/ui/Card.vue';
import Badge from '@/components/ui/Badge.vue';
import Input from '@/components/ui/Input.vue';
import PubkeyDisplay from '@/components/PubkeyDisplay.vue';
import PermissionPicker from '@/components/PermissionPicker.vue';
import QrPasteBox from '@/components/QrPasteBox.vue';
import { splitUriPermissions } from '@/lib/permissions';
import {
  DEFAULT_CONNECTION_PERMISSIONS,
  formatPermission,
  type PermissionDescriptor,
} from '@bunker46/shared-types';

const router = useRouter();
const route = useRoute();
const ui = useUiStore();
const { formatDateTime } = useFormatting();

const grantedCount = (c: Connection) => c.permissions.filter((p) => p.allowed).length;
const pendingCount = (c: Connection) => c.permissions.filter((p) => !p.allowed).length;
const loggedOut = (c: Connection) => c.status === 'REVOKED' && !!c.loggedOutAt;

interface Connection {
  id: string;
  name: string;
  logoUrl?: string;
  status: string;
  /** Set when the app itself ended the session (NIP-46 logout); the status is REVOKED then. */
  loggedOutAt?: string | null;
  clientPubkey: string;
  relays: string[];
  loggingEnabled: boolean;
  approvalMode?: 'DENY' | 'ASK';
  lastActivity?: string;
  createdAt: string;
  nsecKey: { publicKey: string; label: string };
  permissions: Array<{ method: string; kind?: number; allowed?: boolean }>;
  _count: { logs: number };
}

interface NsecKey {
  id: string;
  publicKey: string;
  label: string;
  createdAt: string;
}

const connections = ref<Connection[]>([]);
const nsecKeys = ref<NsecKey[]>([]);
const loading = ref(true);

const searchQuery = ref('');
type SortOption = 'lastUsed' | 'created' | 'name';
const sortBy = ref<SortOption>('lastUsed');

const filteredAndSortedConnections = computed(() => {
  const q = searchQuery.value.toLowerCase().trim();
  let list = connections.value;

  if (q) {
    list = list.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.nsecKey.label.toLowerCase().includes(q) ||
        c.clientPubkey.toLowerCase().includes(q),
    );
  }

  return [...list].sort((a, b) => {
    if (sortBy.value === 'name') {
      return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
    }
    if (sortBy.value === 'created') {
      return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
    }
    // lastUsed: sort by lastActivity desc, nulls last, then createdAt desc
    const aTime = a.lastActivity ? new Date(a.lastActivity).getTime() : 0;
    const bTime = b.lastActivity ? new Date(b.lastActivity).getTime() : 0;
    if (bTime !== aTime) return bTime - aTime;
    return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
  });
});

const mode = ref<'idle' | 'generate' | 'import'>('idle');
const selectedKeyId = ref('');
const connectionName = ref('');
const generatedUri = ref('');
const generatedUriQr = ref('');
const generating = ref(false);
const copied = ref(false);
const error = ref('');

// What the operator grants, per form. Since the operator creates the connection they are authoritative:
// these become its GRANTED permissions (default-deny for everything else). `ask` holds a request the
// connection has no permission for, for the operator to decide on the Approvals page, instead of
// refusing it. Both forms start with it on. Not every client can wait for an answer (the picker says
// so), but one that cannot is refused what it was not granted either way.
const freshDefaults = (): PermissionDescriptor[] => [...DEFAULT_CONNECTION_PERMISSIONS];
const generatePerms = ref<PermissionDescriptor[]>(freshDefaults());
const generateAsk = ref(true);
const importPerms = ref<PermissionDescriptor[]>(freshDefaults());
const importAsk = ref(true);
/** False when the server has no PUBLIC_BASE_URL: nothing can be sent as ASK then. */
const canAsk = useStore($approvalsCanAsk);
/** What the pasted URI asked for beyond the kinds it pre-ticks: shown, never ticked. */
const importFlagged = ref<PermissionDescriptor[]>([]);

const bunkerUri = ref('');
const uriPreviewImage = ref('');
const creating = ref(false);
/** Whether the current name was filled in from a URI. */
let nameFromUri = false;

function setConnectionName(name: string) {
  nameFromUri = false;
  connectionName.value = name;
}

// A new QR code replaces the client on the form, so nothing of the previous one may stay behind:
// the URI watcher only fills an empty name, and leaves the permissions alone when the URI is emptied.
function onQrScanning() {
  bunkerUri.value = '';
  if (nameFromUri) setConnectionName('');
  importPerms.value = freshDefaults();
  importFlagged.value = [];
  error.value = '';
}

function onQrDecoded(uri: string) {
  // A URI the operator entered while the image was being read stays.
  if (!bunkerUri.value) bunkerUri.value = uri;
}

/**
 * Reads overlap (mount, activity events, a reopened stream, the Refresh button, after an import) and can
 * answer out of order. Each read takes a number, and its answer applies unless a read started later has
 * already been applied: an older answer never replaces a newer one, and a slow read still lands when
 * nothing newer has.
 */
let readSeq = 0;
let connectionsApplied = 0;
let keysApplied = 0;

function applyConnections(seq: number, conns: Connection[]) {
  if (seq < connectionsApplied) return;
  connectionsApplied = seq;
  connections.value = conns;
}

async function readConnections() {
  const seq = ++readSeq;
  applyConnections(seq, await api.get<Connection[]>('/connections'));
}

/**
 * Set when a refresh cleared a key that disappeared: the default must not fill in again by itself,
 * or the picker would change under the operator. Cleared when they pick a key or enter a form again.
 */
let keyChoiceCleared = false;

watch(selectedKeyId, (id) => {
  if (id) keyChoiceCleared = false;
});

async function loadConnectionsAndKeys() {
  const seq = ++readSeq;
  try {
    const [conns, keys] = await Promise.all([
      api.get<Connection[]>('/connections'),
      api.get<NsecKey[]>('/connections/nsec-keys'),
    ]);
    applyConnections(seq, conns);
    // An older key list must not replace a newer one, nor clear a key the operator chose from it.
    if (seq < keysApplied) return;
    keysApplied = seq;
    nsecKeys.value = keys;
    // Never overwrite a key the operator chose while it still exists. If it is gone, clear it so
    // they choose again; the default fills in only when nothing was chosen or cleared.
    const chosen = selectedKeyId.value;
    if (chosen && !keys.some((k) => k.id === chosen)) {
      selectedKeyId.value = '';
      keyChoiceCleared = true;
    } else if (
      !chosen &&
      !keyChoiceCleared &&
      ui.defaultKeyId &&
      keys.some((k) => k.id === ui.defaultKeyId)
    ) {
      selectedKeyId.value = ui.defaultKeyId;
    }
  } catch {
    // ignore
  } finally {
    loading.value = false;
  }
}

/** Check for ?import= or ?nostrconnect= (e.g. from extension redirect) and pre-fill the Use Nostrconnect URI form. */
function applyImportQuery() {
  const raw = (route.query.import as string) ?? (route.query.nostrconnect as string) ?? '';
  const uri = (typeof raw === 'string' ? raw : '').trim();
  if (!uri.startsWith('nostrconnect://')) return;
  bunkerUri.value = uri;
  enterMode('import');
  // Replace URL without the query so the param does not linger in the address bar
  router.replace({ path: route.path, query: {} });
}

onMounted(async () => {
  await loadConnectionsAndKeys();
  applyImportQuery();
});

useActivityStream(() => {
  loadConnectionsAndKeys();
});

// Parse nostrconnect:// URI reactively to extract name + image
watch(bunkerUri, (uri) => {
  uriPreviewImage.value = '';
  if (!uri.trim().startsWith('nostrconnect://')) return;
  try {
    const withoutScheme = uri.replace(/^nostrconnect:\/\//, 'http://x/');
    const url = new URL(withoutScheme);
    const name = url.searchParams.get('name');
    const image = url.searchParams.get('image');
    if (name && !connectionName.value) {
      connectionName.value = name;
      nameFromUri = true;
    }
    if (image) uriPreviewImage.value = image;
    // Pre-select the kinds the app asks for. It is only a starting point: the operator sees every
    // entry in the picker below and decides what is actually granted. A wider ask (every kind, any
    // encrypt or decrypt) is listed, not ticked.
    const asked = splitUriPermissions(url.searchParams.get('perms'));
    importPerms.value = asked.picked;
    importFlagged.value = asked.flagged;
  } catch {
    // invalid URL, ignore
  }
});

// Also reset image preview when URI is cleared
watch(mode, () => {
  uriPreviewImage.value = '';
});

// Generate QR code for the bunker URI when it is set
watch(generatedUri, async (uri) => {
  if (!uri) {
    generatedUriQr.value = '';
    return;
  }
  try {
    const qrcode = await import('qrcode');
    generatedUriQr.value = await qrcode.toDataURL(uri, {
      width: 256,
      margin: 2,
      color: { dark: '#000000', light: '#ffffff' },
    });
  } catch {
    generatedUriQr.value = '';
  }
});

function reset() {
  mode.value = 'idle';
  // keep selectedKeyId so the default key stays selected
  setConnectionName('');
  generatedUri.value = '';
  generatedUriQr.value = '';
  generating.value = false;
  copied.value = false;
  error.value = '';
  bunkerUri.value = '';
  uriPreviewImage.value = '';
  creating.value = false;
  generatePerms.value = freshDefaults();
  generateAsk.value = true;
  importPerms.value = freshDefaults();
  importAsk.value = true;
  importFlagged.value = [];
}

function enterMode(m: 'generate' | 'import') {
  mode.value = m;
  keyChoiceCleared = false;
  // pre-select default key when entering a mode
  if (
    !selectedKeyId.value &&
    ui.defaultKeyId &&
    nsecKeys.value.some((k) => k.id === ui.defaultKeyId)
  ) {
    selectedKeyId.value = ui.defaultKeyId;
  }
}

async function generateBunkerUri() {
  if (!selectedKeyId.value) return;
  generating.value = true;
  error.value = '';
  try {
    const res = await api.post<{ uri: string }>('/bunker/generate-bunker-uri', {
      nsecKeyId: selectedKeyId.value,
      name: connectionName.value || undefined,
      permissions: generatePerms.value,
      approvalMode: generateAsk.value && canAsk.value ? 'ASK' : 'DENY',
    });
    generatedUri.value = res.uri;
  } catch (err) {
    error.value = err instanceof Error ? err.message : 'Failed to generate URI';
  } finally {
    generating.value = false;
  }
}

async function copyUri() {
  await navigator.clipboard.writeText(generatedUri.value);
  copied.value = true;
  setTimeout(() => (copied.value = false), 2000);
}

async function importConnection() {
  if (!bunkerUri.value.trim() || !selectedKeyId.value) return;
  creating.value = true;
  error.value = '';

  // Read everything the operator reviewed before the first await: the URI watcher may replace the
  // picker's list while the parse request is pending, and it must not be paired with this client.
  const uri = bunkerUri.value;
  const keyId = selectedKeyId.value;
  const permissions = importPerms.value.map((p) => ({ ...p }));
  const approvalMode = importAsk.value && canAsk.value ? 'ASK' : 'DENY';

  try {
    const parsed = await api.post<any>('/bunker/parse-uri', { uri });
    if (parsed.type === 'invalid') {
      error.value = parsed.error || 'Invalid URI';
      return;
    }

    const clientPubkey =
      parsed.type === 'nostrconnect'
        ? parsed.clientPubkey || parsed.pubkey || ''
        : parsed.pubkey || '';

    await api.post('/connections', {
      nsecKeyId: keyId,
      clientPubkey,
      name: connectionName.value || parsed.name || 'Unnamed Connection',
      logoUrl: uriPreviewImage.value || parsed.image || undefined,
      relays: parsed.relays || [],
      secret: parsed.secret,
      remotePubkey: parsed.type === 'bunker' ? parsed.pubkey : undefined,
      // Exactly what the picker shows, as a list: edited entries are what is granted.
      permissions,
      approvalMode,
      type: parsed.type,
    });

    await readConnections();
    reset();
  } catch (err) {
    error.value = err instanceof Error ? err.message : 'Failed to create connection';
  } finally {
    creating.value = false;
  }
}

async function refreshConnections() {
  await readConnections();
}

function statusVariant(status: string) {
  switch (status) {
    case 'ACTIVE':
      return 'success' as const;
    case 'PENDING':
      return 'default' as const;
    case 'REVOKED':
      return 'destructive' as const;
    default:
      return 'secondary' as const;
  }
}
</script>

<template>
  <div>
    <div class="flex items-center justify-between mb-6">
      <h1 class="text-2xl font-bold">Connections</h1>
      <div v-if="mode === 'idle'" class="flex gap-2">
        <Button @click="enterMode('generate')">
          <KeyRound class="w-4 h-4 mr-2 shrink-0" />
          Generate bunker:// URI
        </Button>
        <Button variant="ghost" @click="enterMode('import')">
          <Link2 class="w-4 h-4 mr-2 shrink-0" />
          Use Nostrconnect URI
        </Button>
      </div>
      <Button v-else variant="ghost" @click="reset"> Cancel </Button>
    </div>

    <!-- Generate bunker:// URI -->
    <Card v-if="mode === 'generate'" class="mb-6">
      <h2 class="text-lg font-semibold mb-2">Generate bunker:// URI</h2>
      <p class="text-sm text-muted-foreground mb-4">
        Generate a URI and paste it into any NIP-46 compatible app (Primal, Amethyst, etc.) to allow
        it to use your key for signing.
      </p>

      <div v-if="!generatedUri" class="space-y-4">
        <div>
          <label class="text-sm font-medium mb-1.5 block">Nsec Key</label>
          <select
            v-model="selectedKeyId"
            class="w-full rounded-lg border border-border bg-background px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
          >
            <option value="" disabled>Select a key...</option>
            <option v-for="key in nsecKeys" :key="key.id" :value="key.id">
              {{ key.label }}{{ ui.defaultKeyId === key.id ? ' ★' : '' }}
            </option>
          </select>
        </div>
        <div>
          <label class="text-sm font-medium mb-1.5 block">Connection Name (optional)</label>
          <Input v-model="connectionName" placeholder="e.g. Primal, Coracle..." />
        </div>

        <!-- Operator-chosen permissions, granted on connect (default-deny). -->
        <PermissionPicker v-model:permissions="generatePerms" v-model:ask="generateAsk" />

        <p v-if="nsecKeys.length === 0" class="text-sm text-muted-foreground">
          <router-link to="/keys" class="text-primary hover:underline">
            Add an nsec key
          </router-link>
          first.
        </p>
        <p v-if="error" class="text-sm text-destructive">
          {{ error }}
        </p>
        <Button :loading="generating" :disabled="!selectedKeyId" @click="generateBunkerUri">
          Generate URI
        </Button>
      </div>

      <div v-else class="space-y-4">
        <div class="p-4 rounded-lg bg-muted/50 border border-border">
          <p class="text-xs text-muted-foreground mb-2">
            Copy this URI into your Nostr client or scan the QR code:
          </p>
          <div class="flex flex-col sm:flex-row items-start gap-4">
            <img
              v-if="generatedUriQr"
              :src="generatedUriQr"
              alt="Bunker URI QR code"
              class="w-48 h-48 rounded border border-border bg-white shrink-0"
            />
            <div
              class="font-mono text-sm break-all select-all bg-background rounded p-3 border border-border min-w-0 flex-1"
            >
              {{ generatedUri }}
            </div>
          </div>
        </div>
        <div class="flex gap-3">
          <Button @click="copyUri">
            {{ copied ? 'Copied!' : 'Copy to Clipboard' }}
          </Button>
          <Button variant="ghost" @click="generatedUri = ''"> Generate Another </Button>
        </div>
        <p class="text-xs text-muted-foreground">
          Waiting for client to connect... The connection will appear automatically once the client
          sends a connect request.
          <button
            class="text-primary hover:underline ml-1 cursor-pointer"
            @click="refreshConnections"
          >
            Refresh
          </button>
        </p>
      </div>
    </Card>

    <!-- Use Nostrconnect URI -->
    <Card v-if="mode === 'import'" class="mb-6">
      <h2 class="text-lg font-semibold mb-2">Use Nostrconnect URI</h2>
      <p class="text-sm text-muted-foreground mb-4">
        Paste a <code class="text-primary">nostrconnect://</code> URI from a client app, or a
        screenshot of its QR code.
      </p>
      <div class="space-y-4">
        <div>
          <label class="text-sm font-medium mb-1.5 block">Nostrconnect URI</label>
          <Input v-model="bunkerUri" placeholder="nostrconnect://..." class="font-mono text-sm" />
        </div>
        <QrPasteBox :disabled="creating" @scanning="onQrScanning" @decoded="onQrDecoded" />

        <!-- Image preview extracted from URI -->
        <div
          v-if="uriPreviewImage"
          class="flex items-center gap-3 p-3 rounded-lg bg-muted/50 border border-border"
        >
          <img
            :src="uriPreviewImage"
            alt="App icon"
            class="w-12 h-12 rounded-lg object-contain bg-white"
            @error="uriPreviewImage = ''"
          />
          <div>
            <p class="text-sm font-medium">
              {{ connectionName || 'Unknown App' }}
            </p>
            <p class="text-xs text-muted-foreground">Extracted from URI</p>
          </div>
        </div>

        <div>
          <label class="text-sm font-medium mb-1.5 block">Nsec Key</label>
          <select
            v-model="selectedKeyId"
            class="w-full rounded-lg border border-border bg-background px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
          >
            <option value="" disabled>Select a key...</option>
            <option v-for="key in nsecKeys" :key="key.id" :value="key.id">
              {{ key.label }}{{ ui.defaultKeyId === key.id ? ' ★' : '' }}
            </option>
          </select>
        </div>
        <div>
          <label class="text-sm font-medium mb-1.5 block">Connection Name</label>
          <Input
            :model-value="connectionName"
            placeholder="e.g. My App"
            @update:model-value="setConnectionName"
          />
        </div>

        <!-- What the app asked for is pre-selected; what is shown here is what gets granted. -->
        <PermissionPicker v-model:permissions="importPerms" v-model:ask="importAsk" />
        <p
          v-if="importFlagged.length"
          class="rounded border border-amber-500/50 bg-amber-500/10 p-2 text-xs"
          data-testid="uri-flagged"
        >
          This app also asked for
          <span v-for="p in importFlagged" :key="formatPermission(p)" class="font-mono mr-1">{{
            formatPermission(p)
          }}</span>
          . These are wide permissions (a login, a profile, an encrypt or decrypt, ...) and need
          your confirmation: they are not ticked above. Tick one there only if you mean this app to
          have it for good. A login stays "ask each time" until you do.
        </p>

        <p v-if="error" class="text-sm text-destructive">
          {{ error }}
        </p>
        <Button
          :loading="creating"
          :disabled="!bunkerUri.trim() || !selectedKeyId"
          @click="importConnection"
        >
          Create Connection
        </Button>
      </div>
    </Card>

    <!-- Search and sort -->
    <div
      v-if="!loading && connections.length > 0 && mode === 'idle'"
      class="flex flex-col sm:flex-row gap-3 mb-4"
    >
      <div class="relative flex-1">
        <Search
          class="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground pointer-events-none"
        />
        <Input v-model="searchQuery" placeholder="Search by name, key or pubkey…" class="pl-9" />
      </div>
      <select
        v-model="sortBy"
        class="rounded-lg border border-border bg-background px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring shrink-0"
      >
        <option value="lastUsed">Sort: Last used</option>
        <option value="created">Sort: Created</option>
        <option value="name">Sort: Name</option>
      </select>
    </div>

    <!-- Loading -->
    <div v-if="loading" class="text-muted-foreground">Loading connections...</div>

    <!-- Empty state -->
    <div v-else-if="connections.length === 0 && mode === 'idle'" class="text-center py-12">
      <div class="flex justify-center mb-4">
        <Plug class="w-12 h-12 text-muted-foreground" />
      </div>
      <p class="text-muted-foreground mb-2">No connections yet</p>
      <p class="text-sm text-muted-foreground mb-4">
        Generate a <code class="text-primary">bunker://</code> URI and paste it into a Nostr client
        to get started.
      </p>
      <div class="flex gap-3 justify-center">
        <Button @click="enterMode('generate')">
          <KeyRound class="w-4 h-4 mr-2 shrink-0" />
          Generate bunker:// URI
        </Button>
      </div>
    </div>

    <!-- No search results -->
    <div
      v-else-if="connections.length > 0 && filteredAndSortedConnections.length === 0"
      class="text-center py-12"
    >
      <p class="text-muted-foreground">No connections match your search.</p>
    </div>

    <!-- Connection list -->
    <div
      v-else-if="filteredAndSortedConnections.length > 0"
      class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4"
    >
      <Card
        v-for="conn in filteredAndSortedConnections"
        :key="conn.id"
        class="cursor-pointer hover:border-primary/50 transition-colors"
        @click="router.push(`/connections/${conn.id}`)"
      >
        <div class="flex items-start gap-3">
          <div v-if="conn.logoUrl" class="w-10 h-10 rounded-lg bg-muted shrink-0 overflow-hidden">
            <img :src="conn.logoUrl" :alt="conn.name" class="w-full h-full object-cover" />
          </div>
          <div
            v-else
            class="w-10 h-10 rounded-lg bg-primary/10 flex items-center justify-center shrink-0"
          >
            <span class="text-primary font-bold">{{ conn.name.charAt(0).toUpperCase() }}</span>
          </div>

          <div class="flex-1 min-w-0">
            <div class="flex items-center gap-2">
              <h3 class="font-semibold truncate">
                {{ conn.name }}
              </h3>
              <Badge v-if="loggedOut(conn)" variant="secondary" data-testid="logged-out">
                LOGGED OUT
              </Badge>
              <Badge v-else :variant="statusVariant(conn.status)">
                {{ conn.status }}
              </Badge>
            </div>
            <p class="text-xs text-muted-foreground mt-1 flex items-center gap-1 truncate">
              <span class="truncate">{{ conn.nsecKey.label }} · </span>
              <span @click.stop
                ><PubkeyDisplay :pubkey="conn.clientPubkey" :truncate="true"
              /></span>
            </p>
            <div class="flex items-center gap-3 mt-2 text-xs text-muted-foreground flex-wrap">
              <span class="flex items-center gap-1">
                <Lock class="w-3.5 h-3.5 shrink-0" />
                {{ grantedCount(conn) }} granted
              </span>
              <span
                v-if="pendingCount(conn) > 0"
                class="flex items-center gap-1 text-amber-600 dark:text-amber-400 font-medium"
              >
                {{ pendingCount(conn) }} pending
              </span>
              <span v-if="conn.approvalMode === 'ASK'" title="Asks you instead of refusing">
                asks you
              </span>
              <span v-if="loggedOut(conn)">
                Logged out by the app {{ formatDateTime(conn.loggedOutAt!) }}
              </span>
              <span>{{ conn._count.logs }} logs</span>
              <span v-if="conn.lastActivity"> Last: {{ formatDateTime(conn.lastActivity) }} </span>
            </div>
          </div>
        </div>
      </Card>
    </div>
  </div>
</template>
