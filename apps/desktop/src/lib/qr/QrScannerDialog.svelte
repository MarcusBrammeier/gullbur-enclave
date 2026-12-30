<script lang="ts">
  /**
   * QrScannerDialog — camera-less QR scan for Send's recipient step.
   *
   * Reads a QR image from a file input or a paste event, decodes it with jsQR
   * (`platform.decodeQrBitmap`, via qrImage.decodeQrFile) and hands the payload
   * to the caller. A pasted address / payment URI text is accepted as well.
   * It never auto-sends: the caller only fills the recipient field.
   */
  import Dialog from '$lib/ui/Dialog.svelte';
  import Spinner from '$lib/ui/Spinner.svelte';
  import { decodeQrFile } from './qrImage';

  let {
    open = $bindable(false),
    onscan,
    onclose,
  }: {
    open?: boolean;
    onscan: (payload: string) => void;
    onclose?: () => void;
  } = $props();

  let busy = $state(false);
  let error = $state('');

  function accept(text: string): boolean {
    const payload = text.trim();
    if (!payload) {
      error = 'No address or payment code found.';
      return false;
    }
    error = '';
    open = false;
    onscan(payload);
    return true;
  }

  async function handleFile(file: Blob): Promise<void> {
    busy = true;
    error = '';
    try {
      const text = await decodeQrFile(file);
      if (text) {
        accept(text);
      } else {
        error = 'No QR code found in that image. Try another image or paste the address.';
      }
    } catch {
      error = 'Could not read that image. Try a PNG or JPG screenshot of the QR.';
    } finally {
      busy = false;
    }
  }

  function onFileChange(event: Event): void {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (file) void handleFile(file);
  }

  function onPaste(event: Event): void {
    if (!open) return;
    const clipboard = (event as ClipboardEvent).clipboardData;
    if (!clipboard) return;
    const file =
      clipboard.files?.[0] ??
      Array.from(clipboard.items ?? [])
        .find((item) => item.kind === 'file')
        ?.getAsFile();
    if (file) {
      event.preventDefault();
      void handleFile(file);
      return;
    }
    const text = clipboard.getData?.('text/plain') ?? '';
    if (text.trim()) {
      event.preventDefault();
      accept(text);
    }
  }

  async function pasteImage(): Promise<void> {
    error = '';
    try {
      if (typeof navigator === 'undefined' || !navigator.clipboard?.read) {
        throw new Error('Clipboard unavailable');
      }
      const items = await navigator.clipboard.read();
      for (const item of items) {
        const type = item.types.find((candidate) => candidate.startsWith('image/'));
        if (type) {
          await handleFile(await item.getType(type));
          return;
        }
      }
      error = 'Clipboard has no image. Copy a QR image or paste the address text.';
    } catch {
      error = 'Could not read the clipboard. Choose an image file instead.';
    }
  }

  function handleClose(): void {
    error = '';
    busy = false;
    onclose?.();
  }
</script>

<svelte:window onpaste={onPaste} />

<Dialog
  bind:open
  title="Scan QR code"
  description="Choose a QR image, paste one, or paste the address text. Camera scanning is not used."
  onclose={handleClose}
>
  <div class="scanner" data-testid="qr-scanner-dialog">
    <div class="drop">
      <p class="label">QR image</p>
      <input
        type="file"
        accept="image/*"
        aria-label="Choose QR image"
        data-testid="qr-file-input"
        onchange={onFileChange}
      />
      <div class="row">
        <button
          type="button"
          class="btn secondary"
          data-testid="qr-paste-image"
          onclick={() => void pasteImage()}
        >
          Paste image
        </button>
      </div>
    </div>

    {#if busy}
      <p class="busy" role="status" data-testid="qr-scanner-busy">
        <Spinner size={14} /> Reading image…
      </p>
    {/if}

    {#if error}
      <p class="error" role="alert" data-testid="qr-scanner-error">{error}</p>
    {/if}

    <p class="hint">Or paste a recipient address or payment URI directly (Ctrl/⌘+V).</p>
  </div>
</Dialog>

<style>
  .scanner {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .drop {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    padding: var(--g-space-16);
    background: var(--g-surface-2);
    border: 1px dashed var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .label {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-secondary);
  }
  input[type='file'] {
    font-family: var(--g-font-sans);
    font-size: var(--g-type-small-size);
    color: var(--g-text-primary);
  }
  .row {
    display: flex;
    gap: var(--g-space-8);
  }
  .btn {
    block-size: var(--g-control-sm);
    padding-inline: var(--g-space-12);
    border-radius: var(--g-radius-button);
    border: 1px solid var(--g-hairline);
    background: var(--g-surface-1);
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-caption-size);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
  }
  .btn:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .busy {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .error {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .hint {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-tertiary);
  }
</style>
