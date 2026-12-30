<script setup lang="ts">
import { ref } from 'vue';
import Button from '@/components/ui/Button.vue';

const props = defineProps<{
  /** The codes, in the one moment the server shows them. */
  codes: string[];
}>();
defineEmits<{ saved: [] }>();

const copyStatus = ref('');

async function copy() {
  try {
    await navigator.clipboard.writeText(props.codes.join('\n'));
    copyStatus.value = 'Copied.';
  } catch {
    // Plain HTTP or a refused permission: the codes are on the page to be selected by hand.
    copyStatus.value = 'Copying did not work. Select the codes and copy them by hand.';
  }
}
</script>

<template>
  <div data-testid="recovery-codes">
    <h3 class="text-base font-semibold mb-2">Save your recovery codes</h3>
    <p class="text-sm text-muted-foreground mb-3">
      Each code signs you in once, together with your password, if you lose your authenticator. They
      are shown only now. Keep them somewhere other than your authenticator.
    </p>
    <ul
      class="grid grid-cols-1 gap-1 rounded-lg border border-border bg-muted/30 p-3 mb-3 font-mono text-xs"
    >
      <li v-for="code in codes" :key="code" data-testid="recovery-code">
        {{ code }}
      </li>
    </ul>
    <p v-if="copyStatus" role="status" class="text-sm text-muted-foreground mb-3">
      {{ copyStatus }}
    </p>
    <div class="flex gap-3">
      <Button variant="outline" @click="copy"> Copy </Button>
      <Button @click="$emit('saved')"> I have saved them </Button>
    </div>
  </div>
</template>
