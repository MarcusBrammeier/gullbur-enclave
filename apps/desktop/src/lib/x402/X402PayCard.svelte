<script lang="ts">
  /**
   * x402 payment card (Tools `/tools#x402`).
   *
   * Calls `vault.x402_pay {url, method, body?, headers?, network}`. The vault
   * signs an exact-amount x402 payment authorization only after the user
   * approves it in the global approval prompt, so the Pay button stays busy
   * while the prompt is open. Selecting Base Mainnet (`base`) is pre-guarded
   * with `guardMainnetAction('base')` to close the alias gap where the
   * backend's string-id beta gate can be bypassed by a CAIP-2 challenge.
   * Results cover paid:true (payment terms + settlement header), paid:false
   * (plain HTTP response, no charge) and denial/errors.
   */
  import { Badge, Button, Callout, Card, CopyButton, Field, Segmented, Select } from '$lib/ui';
  import { x402Pay } from '$lib/vault.svelte';
  import { guardMainnetAction } from '$lib/beta/betaGate.svelte';
  import type { VaultX402PayResponse } from '$lib/types';
  import {
    X402_APPROVAL_NOTE,
    X402_METHODS,
    X402_NETWORKS,
    describeX402Error,
    parseX402Headers,
    validateX402Form,
    x402BodyPreview,
    x402NetworkLabel,
    x402PaymentNetworkLabel,
  } from './x402Model';

  type HeaderRow = { id: number; key: string; value: string };

  let url = $state('');
  let method = $state('GET');
  let body = $state('');
  let network = $state('base-sepolia');
  let headerRows = $state<HeaderRow[]>([]);
  let nextHeaderId = 1;
  let busy = $state(false);
  let error = $state('');
  let result = $state<VaultX402PayResponse | null>(null);
  // The selection warning counts as the single "Continue" for the next Pay.
  let baseApprovedOnce = $state(false);

  let methodOptions = X402_METHODS.map((value) => ({ value, label: value }));
  let networkOptions = X402_NETWORKS.map((value) => ({ value, label: x402NetworkLabel(value) }));

  async function setNetwork(next: string): Promise<void> {
    if (next === 'base') {
      baseApprovedOnce = false;
      const allowed = await guardMainnetAction('base', { force: true });
      if (!allowed) {
        network = 'base-sepolia';
        return;
      }
      baseApprovedOnce = true;
      return;
    }
    baseApprovedOnce = false;
  }

  function addHeader(): void {
    headerRows = [...headerRows, { id: nextHeaderId++, key: '', value: '' }];
  }

  function removeHeader(id: number): void {
    headerRows = headerRows.filter((row) => row.id !== id);
  }

  async function pay(): Promise<void> {
    if (busy) return;
    error = '';
    result = null;
    const check = validateX402Form({ url, method, body, network });
    if (!check.ok) {
      error = check.error;
      return;
    }
    const headerCheck = parseX402Headers(headerRows);
    if (!headerCheck.ok) {
      error = headerCheck.error;
      return;
    }
    const request = check.request;
    if (request.network === 'base' && !baseApprovedOnce) {
      const allowed = await guardMainnetAction('base', { force: true });
      if (!allowed) return;
    }
    baseApprovedOnce = false;
    const headers = headerCheck.headers;
    const hasHeaders = Object.keys(headers).length > 0;
    busy = true;
    try {
      result = await x402Pay({
        url: request.url,
        method: request.method,
        ...(request.body !== undefined ? { body: request.body } : {}),
        ...(hasHeaders ? { headers } : {}),
        network: request.network,
      });
    } catch (e) {
      error = describeX402Error(e);
    } finally {
      busy = false;
    }
  }
</script>

<section class="x402-card" data-testid="x402-card" aria-label="x402 payment">
  <Card
    title="x402 payment"
    lede="Request an HTTP resource that answers 402 Payment Required. The vault reads the x402 challenge and signs an exact-amount payment authorization with your EVM key."
  >
    <p class="note" data-testid="x402-approval-note">{X402_APPROVAL_NOTE}</p>

    <div class="workspace">
      <div class="form">
        <Field
          id="x402-url"
          label="URL"
          bind:value={url}
          placeholder="https://example.com/paid"
          helper="http(s) URL of the paid resource."
        />

        <div class="row">
          <div class="field-block">
            <span class="field-label">Method</span>
            <Segmented options={methodOptions} bind:value={method} ariaLabel="Method" disabled={busy} />
          </div>
          <div class="field-block">
            <Select
              id="x402-network"
              label="Network"
              options={networkOptions}
              bind:value={network}
              disabled={busy}
              onchange={(value: string) => void setNetwork(value)}
            />
          </div>
        </div>

        <details class="headers" data-testid="x402-headers">
          <summary>Request headers{headerRows.length > 0 ? ` (${headerRows.length})` : ''}</summary>
          <div class="header-rows">
            {#each headerRows as row (row.id)}
              <div class="header-row" data-testid="x402-header-row">
                <input
                  type="text"
                  aria-label="Header name"
                  placeholder="Authorization"
                  autocomplete="off"
                  bind:value={row.key}
                />
                <input
                  type="text"
                  aria-label="Header value"
                  placeholder="Bearer …"
                  autocomplete="off"
                  bind:value={row.value}
                />
                <Button
                  variant="ghost"
                  size="sm"
                  label="Remove header"
                  onclick={() => removeHeader(row.id)}
                />
              </div>
            {/each}
            <div>
              <Button variant="secondary" size="sm" icon="plus" label="Add header" onclick={addHeader} />
            </div>
          </div>
        </details>

        {#if method === 'POST'}
          <div class="field-block">
            <label for="x402-body">Request body</label>
            <textarea
              id="x402-body"
              data-testid="x402-body"
              rows="4"
              bind:value={body}
              placeholder={'{"prompt":"hello"}'}
            ></textarea>
          </div>
        {/if}

        <div class="actions">
          <Button
            variant="primary"
            label={busy ? 'Waiting for approval…' : 'Pay'}
            icon="send"
            busy={busy}
            disabled={!url.trim()}
            onclick={() => void pay()}
          />
        </div>
      </div>

      <div class="response-pane" data-testid="x402-response">
        {#if busy}
          <p class="pending" role="status" data-testid="x402-pending">
            Waiting for approval… Nothing is paid until you approve the prompt.
          </p>
        {/if}

        {#if error}
          <div data-testid="x402-error">
            <Callout tone="error">
              <p>{error}</p>
            </Callout>
          </div>
        {/if}

        {#if result}
          <div class="result" data-testid="x402-result">
            <div class="result-head">
              <span class="result-label">Result</span>
              <span data-testid="x402-status">
                <Badge tone="neutral" label={`HTTP ${result.status}`} />
              </span>
              <span data-testid="x402-paid">
                <Badge tone={result.paid ? 'verified' : 'neutral'} label={result.paid ? 'Paid' : 'Not paid'} />
              </span>
            </div>

            {#if result.paid && result.payment}
              <dl class="detail-list" data-testid="x402-payment-details">
                <div class="detail-row">
                  <dt>Amount</dt>
                  <dd class="mono" data-testid="x402-amount">{result.payment.amount}</dd>
                </div>
                <div class="detail-row">
                  <dt>Asset</dt>
                  <dd class="mono" data-testid="x402-asset">{result.payment.asset}</dd>
                </div>
                <div class="detail-row">
                  <dt>Network</dt>
                  <dd class="mono" data-testid="x402-payment-network">
                    {x402PaymentNetworkLabel(result.payment.network)}
                  </dd>
                </div>
                <div class="detail-row">
                  <dt>Pay to</dt>
                  <dd class="mono" data-testid="x402-pay-to">{result.payment.pay_to}</dd>
                </div>
                {#if result.payment.valid_before !== undefined}
                  <div class="detail-row">
                    <dt>Valid before</dt>
                    <dd class="mono" data-testid="x402-valid-before">{result.payment.valid_before}</dd>
                  </div>
                {/if}
              </dl>
            {:else if !result.paid}
              <p class="result-note" data-testid="x402-no-payment">
                No payment was required — the resource answered without a 402 challenge.
              </p>
            {/if}

            {#if result.settlement_header}
              <div class="result-block">
                <span class="result-label">Settlement header</span>
                <div class="copy-row">
                  <code class="result-value mono" data-testid="x402-settlement"
                    >{result.settlement_header}</code
                  >
                  <CopyButton
                    value={result.settlement_header}
                    label="Copy"
                    ariaLabel="Copy settlement header"
                  />
                </div>
              </div>
            {/if}

            <div class="result-block">
              <span class="result-label">Response body</span>
              <pre class="body-preview mono" data-testid="x402-body-preview"
                >{x402BodyPreview(result.body)}</pre
              >
            </div>
            <p class="result-url mono">{result.url}</p>
          </div>
        {:else if !busy && !error}
          <p class="placeholder" data-testid="x402-response-placeholder">
            Payment terms, the HTTP status and the response body appear here after the request.
          </p>
        {/if}
      </div>
    </div>
  </Card>
</section>

<style>
  .x402-card {
    min-inline-size: 0;
  }
  .note {
    margin: 0;
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .workspace {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    gap: var(--g-space-16);
    align-items: start;
  }
  .form {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    min-inline-size: 0;
  }
  .row {
    display: flex;
    gap: var(--g-space-12);
    align-items: flex-start;
  }
  .row > .field-block {
    flex: 1 1 0;
  }
  .field-block {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .field-label,
  label {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-secondary);
  }
  textarea,
  .header-row input {
    padding: 0 var(--g-space-12);
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  textarea {
    padding: var(--g-space-8) var(--g-space-12);
    resize: vertical;
    font-family: var(--g-font-mono);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  textarea:focus-visible,
  .header-row input:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .headers {
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    background: var(--g-surface-2);
    padding: var(--g-space-8) var(--g-space-12);
  }
  .headers summary {
    cursor: pointer;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  .header-rows {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    margin-block-start: var(--g-space-8);
  }
  .header-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto;
    gap: var(--g-space-8);
    align-items: center;
  }
  .header-row input {
    block-size: var(--g-control-sm);
    min-inline-size: 0;
  }
  .actions {
    display: flex;
    gap: var(--g-space-8);
  }
  .response-pane {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    min-inline-size: 0;
  }
  .placeholder,
  .pending {
    margin: 0;
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .result {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    min-inline-size: 0;
  }
  .result-head {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex-wrap: wrap;
  }
  .result-label {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  .detail-list {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  .detail-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: var(--g-space-12);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  dt {
    color: var(--g-text-secondary);
  }
  dd {
    margin: 0;
    color: var(--g-text-primary);
    text-align: end;
    overflow-wrap: anywhere;
  }
  .result-note {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .result-block {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .copy-row {
    display: flex;
    align-items: flex-start;
    gap: var(--g-space-8);
    min-inline-size: 0;
  }
  .result-value,
  .body-preview {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    overflow-wrap: anywhere;
    white-space: pre-wrap;
  }
  .result-value {
    flex: 1 1 auto;
    min-inline-size: 0;
  }
  .body-preview {
    padding: var(--g-space-8);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    max-block-size: 200px;
    overflow-y: auto;
  }
  .result-url {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: var(--g-font-mono);
  }
  @media (max-width: 899px) {
    .workspace {
      grid-template-columns: minmax(0, 1fr);
    }
  }
  @media (max-width: 599px) {
    .row {
      flex-direction: column;
    }
    .header-row {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
