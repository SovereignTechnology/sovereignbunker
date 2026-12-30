<script setup lang="ts">
import { ref } from 'vue';
import { useRouter, useRoute } from 'vue-router';
import { useAuthStore } from '@/stores/auth';
import { useSettingsStore } from '@/stores/settings';
import { api } from '@/lib/api';
import { safeRedirectPath } from '@/lib/redirect';
import Button from '@/components/ui/Button.vue';
import Input from '@/components/ui/Input.vue';
import Card from '@/components/ui/Card.vue';

const router = useRouter();
const route = useRoute();
// Back to the page they were sent from (an approval link, say), else the dashboard.
const afterVerify = safeRedirectPath(route.query.redirect) ?? '/dashboard';
const auth = useAuthStore();
const settings = useSettingsStore();

const code = ref('');
/** Whether the field takes a recovery code instead of one from the authenticator. */
const useRecovery = ref(false);
const error = ref('');
const loading = ref(false);

function toggleRecovery() {
  useRecovery.value = !useRecovery.value;
  code.value = '';
  error.value = '';
}

async function handleVerify() {
  error.value = '';
  loading.value = true;
  try {
    const res = await api.post<{ accessToken: string }>(
      useRecovery.value ? '/auth/totp/recovery' : '/auth/totp/verify',
      { code: code.value },
    );
    auth.setTokens(res.accessToken);
    const profile = await api.get<any>('/users/me');
    auth.setUser(profile);
    await settings.load(res.accessToken);
    // The authenticator is probably gone: the security page is where to set up a new one.
    router.push(useRecovery.value && !route.query.redirect ? '/settings/security' : afterVerify);
  } catch (err) {
    error.value = err instanceof Error ? err.message : 'Invalid code';
  } finally {
    loading.value = false;
  }
}
</script>

<template>
  <div class="w-full max-w-md mx-auto">
    <div class="text-center mb-8">
      <h1 class="text-2xl font-bold">Two-Factor Authentication</h1>
      <p class="text-muted-foreground mt-2">
        {{
          useRecovery
            ? 'Enter one of your recovery codes. Each works once.'
            : 'Enter the 6-digit code from your authenticator app'
        }}
      </p>
    </div>

    <Card>
      <form class="space-y-4" @submit.prevent="handleVerify">
        <div v-if="useRecovery">
          <label for="recovery-code" class="text-sm font-medium mb-1.5 block">Recovery Code</label>
          <Input
            id="recovery-code"
            v-model="code"
            placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
            class="text-center font-mono"
            maxlength="64"
            autocomplete="off"
            autocapitalize="characters"
            spellcheck="false"
          />
        </div>
        <div v-else>
          <label class="text-sm font-medium mb-1.5 block">TOTP Code</label>
          <Input
            v-model="code"
            placeholder="000000"
            class="text-center text-2xl tracking-widest"
            maxlength="6"
            autocomplete="one-time-code"
          />
        </div>
        <p v-if="error" class="text-sm text-destructive">
          {{ error }}
        </p>
        <Button :loading="loading" class="w-full"> Verify </Button>
      </form>
      <button
        type="button"
        class="mt-4 w-full text-center text-sm text-muted-foreground underline"
        @click="toggleRecovery"
      >
        {{ useRecovery ? 'Use your authenticator app' : 'Lost your authenticator?' }}
      </button>
    </Card>
  </div>
</template>
