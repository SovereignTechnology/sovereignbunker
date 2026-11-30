<script setup lang="ts">
import { ref } from 'vue';
import { useStore } from '@nanostores/vue';
import { $alertsOn, $alertsPermission, turnOffAlerts, turnOnAlerts } from '@/stores/desktopAlerts';
import Button from '@/components/ui/Button.vue';

const on = useStore($alertsOn);
const permission = useStore($alertsPermission);
const busy = ref(false);
const problem = ref('');

async function turnOn() {
  problem.value = '';
  busy.value = true;
  try {
    const result = await turnOnAlerts();
    if (result === 'dismissed') {
      problem.value = 'The browser did not get an answer. Choose Allow when it asks.';
    } else if (result === 'failed') {
      problem.value = 'This browser would not show an alert, so desktop alerts stay off.';
    }
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div
    class="mb-6 rounded-lg border border-border bg-muted/40 px-4 py-3 text-sm flex flex-wrap items-center justify-between gap-3"
    data-testid="desktop-alerts"
  >
    <div class="min-w-0 flex-1 basis-64">
      <p v-if="permission === 'unsupported'" class="text-muted-foreground">
        This browser cannot show desktop alerts here.
      </p>
      <p v-else-if="permission === 'denied'" data-testid="desktop-alerts-blocked">
        Desktop alerts are blocked for this site. Allow notifications for it in the browser's site
        settings, then come back to this page.
      </p>
      <template v-else>
        <p class="font-medium" data-testid="desktop-alerts-state">
          {{ on ? 'Desktop alerts are on in this browser' : 'Desktop alerts are off' }}
        </p>
        <p class="text-muted-foreground">
          {{
            on
              ? 'You are alerted when a request is waiting for you, as long as SovereignBunker is open in a tab. An open tab also stays signed in.'
              : 'Get an alert when a request is waiting for you, as long as SovereignBunker is open in a tab. An open tab then also stays signed in.'
          }}
        </p>
      </template>
      <p v-if="problem" class="mt-1 text-destructive" role="alert">
        {{ problem }}
      </p>
    </div>
    <Button
      v-if="on"
      variant="outline"
      size="sm"
      data-testid="desktop-alerts-off"
      @click="turnOffAlerts"
    >
      Turn off
    </Button>
    <Button
      v-else-if="permission !== 'unsupported' && permission !== 'denied'"
      size="sm"
      :loading="busy"
      data-testid="desktop-alerts-on"
      @click="turnOn"
    >
      Turn on desktop alerts
    </Button>
  </div>
</template>
