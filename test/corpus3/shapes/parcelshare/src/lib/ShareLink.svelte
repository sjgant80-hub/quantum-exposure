<script lang="ts">
  import { onMount } from 'svelte';
  import { b64url } from '$lib/encoding';
  import { toast } from '$lib/toast';

  export let parcelId: string;
  export let recipientEmail: string;

  // Both ends must agree on these; the recipient app pins the same values in src/lib/open-link.ts.
  const AGREEMENT = { name: 'ECDH', namedCurve: 'P-256' } as const;
  const TICKET_KEY = { name: 'AES-GCM', length: 128 } as const;

  let ephemeral: CryptoKeyPair | null = null;
  let link = '';
  let pending = false;

  onMount(async () => {
    ephemeral = await crypto.subtle.generateKey(AGREEMENT, false, ['deriveKey']);
  });

  async function ticketKeyFor(recipientJwk: JsonWebKey): Promise<CryptoKey> {
    const recipientPub = await crypto.subtle.importKey('jwk', recipientJwk, AGREEMENT, false, []);
    return crypto.subtle.deriveKey(
      { name: AGREEMENT.name, public: recipientPub },
      ephemeral!.privateKey,
      TICKET_KEY,
      false,
      ['encrypt']
    );
  }

  async function createLink() {
    if (!ephemeral) return;
    pending = true;
    try {
      const res = await fetch(`/api/parcels/${encodeURIComponent(parcelId)}/recipient-key?email=${encodeURIComponent(recipientEmail)}`);
      if (!res.ok) throw new Error(`recipient key lookup failed: ${res.status}`);
      const { jwk, keyId } = await res.json();

      const key = await ticketKeyFor(jwk);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const payload = new TextEncoder().encode(JSON.stringify({ parcelId, exp: Date.now() + 72 * 3600_000 }));
      const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: TICKET_KEY.name, iv }, key, payload));
      const senderPub = await crypto.subtle.exportKey('jwk', ephemeral.publicKey);

      link = `${location.origin}/open#` + [keyId, b64url(JSON.stringify(senderPub)), b64url(iv), b64url(sealed)].join('.');
    } catch (err) {
      console.error(err);
      toast.error('Could not create a share link. Try again in a moment.');
    } finally {
      pending = false;
    }
  }

  async function copy() {
    await navigator.clipboard.writeText(link);
    toast.success('Link copied');
  }
</script>

<div class="share-link">
  <button class="btn btn-primary" on:click={createLink} disabled={pending || !ephemeral}>
    {pending ? 'Creating…' : 'Create share link'}
  </button>

  {#if link}
    <div class="share-link__result">
      <input readonly value={link} aria-label="Share link" />
      <button class="btn" on:click={copy}>Copy</button>
    </div>
    <p class="hint">Only {recipientEmail} can open this link. It expires in 72 hours.</p>
  {/if}
</div>

<style>
  .share-link { display: flex; flex-direction: column; gap: 0.5rem; }
  .share-link__result { display: flex; gap: 0.5rem; }
  .share-link__result input { flex: 1; font-family: var(--mono); }
  .hint { color: var(--text-muted); font-size: 0.875rem; }
</style>
