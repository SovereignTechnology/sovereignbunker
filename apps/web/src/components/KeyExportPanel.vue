<script setup lang="ts">
import { computed, ref } from 'vue';
import { MIN_KEY_FILE_PASSWORD, type KeyExportDto } from '@bunker46/shared-types';
import { api } from '@/lib/api';
import Button from '@/components/ui/Button.vue';
import Input from '@/components/ui/Input.vue';

/**
 * Takes one key out of the server (only shown when the server allows it). The parent removes this
 * component to close it, and with it everything typed here and the key itself: none of it is kept in
 * a store, in the browser's storage or in the address.
 */
const props = defineProps<{ keyId: string; needsCode: boolean }>();
defineEmits<{ close: [] }>();

const format = ref<'ncryptsec' | 'nsec'>('ncryptsec');
const password = ref('');
const code = ref('');
const filePassword = ref('');
const confirmRaw = ref(false);
const busy = ref(false);
const error = ref('');
const exported = ref<KeyExportDto | null>(null);
const copied = ref(false);

const ready = computed(
  () =>
    password.value !== '' &&
    (!props.needsCode || code.value.trim() !== '') &&
    (format.value === 'nsec'
      ? confirmRaw.value
      : filePassword.value.length >= MIN_KEY_FILE_PASSWORD),
);

async function exportKey() {
  if (!ready.value || busy.value) return;
  busy.value = true;
  error.value = '';
  try {
    exported.value = await api.post<KeyExportDto>(`/key-export/${props.keyId}`, {
      format: format.value,
      password: password.value,
      ...(props.needsCode && { code: code.value }),
      ...(format.value === 'nsec' ? { confirmRaw: true } : { filePassword: filePassword.value }),
    });
  } catch (err) {
    error.value = err instanceof Error ? err.message : 'Could not export the key';
  } finally {
    // A code works once; the password is asked for again after any answer.
    password.value = '';
    code.value = '';
    busy.value = false;
  }
}

async function copy() {
  if (!exported.value) return;
  try {
    await navigator.clipboard.writeText(exported.value.key);
    copied.value = true;
  } catch {
    error.value = 'Could not copy. Select the text and copy it yourself.';
  }
}
</script>

<template>
  <div class="mt-4 pt-4 border-t border-border space-y-3" data-testid="key-export">
    <template v-if="exported">
      <p class="text-sm">
        <template v-if="exported.format === 'ncryptsec'">
          This is your key, encrypted. It opens only with the password you chose for it, and nobody
          can recover that password, so keep both.
        </template>
        <template v-else>
          This is your key itself. Whoever sees it can act as you from now on. Put it somewhere
          safe, then close this.
        </template>
      </p>
      <textarea
        :value="exported.key"
        readonly
        rows="3"
        spellcheck="false"
        aria-label="Exported key"
        data-testid="exported-key"
        class="w-full rounded-lg border border-border bg-background px-3 py-2 text-sm font-mono break-all resize-none"
      />
      <p v-if="error" class="text-sm text-destructive" role="alert">
        {{ error }}
      </p>
      <div class="flex gap-2">
        <Button size="sm" @click="copy">
          {{ copied ? 'Copied' : 'Copy' }}
        </Button>
        <Button size="sm" variant="ghost" @click="$emit('close')"> Close </Button>
      </div>
    </template>

    <template v-else>
      <div class="space-y-2 text-sm">
        <label class="flex items-start gap-2 cursor-pointer">
          <input v-model="format" type="radio" value="ncryptsec" class="mt-1" />
          <span>
            <span class="font-medium">Encrypted</span> (<code>ncryptsec</code>): safe to store as a
            backup, needs a password to open.
          </span>
        </label>
        <label class="flex items-start gap-2 cursor-pointer">
          <input v-model="format" type="radio" value="nsec" class="mt-1" />
          <span>
            <span class="font-medium">Raw</span> (<code>nsec</code>): the key itself, readable by
            anyone who sees it.
          </span>
        </label>
      </div>

      <div v-if="format === 'ncryptsec'">
        <label class="text-sm font-medium mb-1.5 block">New password for the backup</label>
        <!-- Readable on purpose: it has to be written down, and as a second password field it would
             make browsers offer to save it over the login password. -->
        <Input
          v-model="filePassword"
          type="text"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          class="font-mono"
          data-testid="file-password"
          :placeholder="`At least ${MIN_KEY_FILE_PASSWORD} characters, not your login password`"
        />
      </div>
      <label v-else class="flex items-start gap-2 text-sm cursor-pointer">
        <input v-model="confirmRaw" type="checkbox" class="mt-1" data-testid="confirm-raw" />
        <span>
          I want the raw key. Whoever gets it can act as me for good, and it cannot be replaced.
        </span>
      </label>

      <div>
        <label class="text-sm font-medium mb-1.5 block">Your login password</label>
        <Input
          v-model="password"
          type="password"
          autocomplete="current-password"
          data-testid="login-password"
          @keydown.enter="exportKey"
        />
      </div>
      <div v-if="needsCode">
        <label class="text-sm font-medium mb-1.5 block">Code from your authenticator</label>
        <Input
          v-model="code"
          type="text"
          inputmode="numeric"
          autocomplete="one-time-code"
          placeholder="123456"
          class="w-32 font-mono"
          data-testid="code"
          @keydown.enter="exportKey"
        />
      </div>

      <p v-if="error" class="text-sm text-destructive" role="alert">
        {{ error }}
      </p>
      <div class="flex gap-2">
        <Button
          size="sm"
          :variant="format === 'nsec' ? 'destructive' : 'default'"
          :loading="busy"
          :disabled="!ready"
          data-testid="export"
          @click="exportKey"
        >
          {{ format === 'nsec' ? 'Show raw key' : 'Export encrypted' }}
        </Button>
        <Button size="sm" variant="ghost" @click="$emit('close')"> Cancel </Button>
      </div>
    </template>
  </div>
</template>
