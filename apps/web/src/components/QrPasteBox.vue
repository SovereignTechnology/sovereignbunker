<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref } from 'vue';
import Button from '@/components/ui/Button.vue';
import { nostrconnectFrom, readNostrconnectQr, type QrFailure } from '@/lib/qrImage';

/**
 * Takes a screenshot of a client's nostrconnect:// QR code: Ctrl+V while this is on screen, the paste
 * button (a phone has no Ctrl+V), or an image file. It only reports the URI; creating the connection
 * stays the operator's click.
 */
const props = defineProps<{ disabled?: boolean }>();
const emit = defineEmits<{
  /** An image is about to be read: whatever the form holds came before it. */
  scanning: [];
  decoded: [uri: string];
}>();

const MESSAGES: Record<QrFailure, string> = {
  unreadable: 'That image could not be read.',
  'no-code': 'No QR code was found in that image. Try a larger or tighter screenshot.',
  'not-nostrconnect': 'That QR code is not a nostrconnect:// link.',
};

const fileInput = ref<HTMLInputElement>();
const busy = ref(false);
const error = ref('');
const canReadClipboard = typeof navigator.clipboard?.read === 'function';
// Only the newest accepted image may fill the form.
let latestScan = 0;
let latestClipboard = 0;

async function scan(image: Blob) {
  if (props.disabled) return;
  // A pending clipboard read must not replace an image accepted after that read began.
  latestClipboard++;
  const mine = ++latestScan;
  error.value = '';
  busy.value = true;
  emit('scanning');
  // Let the form take in that it was emptied, or the same URI coming back would not look new to it.
  await nextTick();
  const result = await readNostrconnectQr(image);
  if (mine !== latestScan) return;
  busy.value = false;
  if ('uri' in result) emit('decoded', result.uri);
  else error.value = MESSAGES[result.failure];
}

function imageIn(data: DataTransfer | null): File | null {
  const item = Array.from(data?.items ?? []).find(
    (i) => i.kind === 'file' && i.type.startsWith('image/'),
  );
  return item?.getAsFile() ?? null;
}

function onPaste(event: ClipboardEvent) {
  const text = event.clipboardData?.getData('text/plain') ?? '';
  // Protect pasted URIs and text headed for a field. Elsewhere, screenshots can carry incidental text.
  if (
    text &&
    (nostrconnectFrom(text) ||
      (event.target instanceof Element && event.target.closest('input, textarea')))
  )
    return;
  const image = imageIn(event.clipboardData);
  if (!image) return;
  event.preventDefault();
  void scan(image);
}

async function pasteFromClipboard() {
  const mine = ++latestClipboard;
  error.value = '';
  try {
    const items = await navigator.clipboard.read();
    if (mine !== latestClipboard) return;
    for (const item of items) {
      const type = item.types.find((t) => t.startsWith('image/'));
      if (!type) continue;
      const image = await item.getType(type);
      if (mine === latestClipboard) return scan(image);
      return;
    }
    error.value = 'There is no image on the clipboard.';
  } catch {
    if (mine !== latestClipboard) return;
    error.value = 'The browser did not allow that. Press Ctrl+V, or choose the image.';
  }
}

function onFile(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  // Cleared so that choosing the same file again reads it again.
  input.value = '';
  if (file) void scan(file);
}

onMounted(() => document.addEventListener('paste', onPaste));
onBeforeUnmount(() => {
  document.removeEventListener('paste', onPaste);
  latestScan++;
  latestClipboard++;
});
</script>

<template>
  <div
    class="rounded-lg border border-dashed border-border bg-muted/30 p-4 space-y-3"
    data-testid="qr-paste"
  >
    <div>
      <p class="text-sm font-medium">Or paste a screenshot of the app's QR code</p>
      <p class="text-xs text-muted-foreground">
        Press Ctrl+V (⌘V on a Mac), or pick an image. It is read in your browser and never uploaded.
      </p>
    </div>
    <div class="flex flex-wrap gap-2">
      <Button
        v-if="canReadClipboard"
        type="button"
        variant="outline"
        size="sm"
        :disabled="disabled"
        @click="pasteFromClipboard"
      >
        Paste image
      </Button>
      <Button
        type="button"
        variant="outline"
        size="sm"
        :disabled="disabled"
        @click="fileInput?.click()"
      >
        Choose image
      </Button>
      <input
        ref="fileInput"
        type="file"
        accept="image/*"
        class="hidden"
        data-testid="qr-file"
        @change="onFile"
      />
    </div>
    <p v-if="busy" role="status" class="text-xs text-muted-foreground">Reading the image…</p>
    <p v-else-if="error" role="alert" class="text-sm text-destructive" data-testid="qr-error">
      {{ error }}
    </p>
  </div>
</template>
