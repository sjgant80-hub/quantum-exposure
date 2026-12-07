<template>
  <section class="secure-note" :aria-busy="busy">
    <header class="secure-note__head">
      <h2>{{ title || 'Untitled note' }}</h2>
      <span v-if="lockedAt" class="secure-note__stamp">locked {{ formatTime(lockedAt) }}</span>
    </header>

    <label class="field">
      <span>Passphrase</span>
      <input
        v-model="passphrase"
        type="password"
        autocomplete="current-password"
        :disabled="busy"
        @keyup.enter="stored ? unlock() : lock()"
      />
    </label>

    <textarea
      v-model="draft"
      class="secure-note__body"
      rows="10"
      :readonly="!!stored && !unlocked"
      placeholder="Write something only you should read…"
    />

    <div class="secure-note__actions">
      <button type="button" :disabled="busy || !passphrase" @click="lock">Lock &amp; save</button>
      <button type="button" :disabled="busy || !stored || !passphrase" @click="unlock">Unlock</button>
    </div>

    <p v-if="error" class="secure-note__error" role="alert">{{ error }}</p>
  </section>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useNotesStore } from '@/stores/notes'
import { toBase64, fromBase64 } from '@/lib/bytes'

const props = defineProps({
  noteId: { type: String, required: true },
  title: { type: String, default: '' },
})

// Envelope v2. v1 notes (plain localStorage) are migrated by stores/notes.js on first open.
const ENVELOPE_VERSION = 2
const KDF_PARAMS = { name: 'PBKDF2', hash: 'SHA-256', iterations: 600_000 }
const NOTE_CIPHER = { name: 'AES-GCM', length: 256 }

const subtle = globalThis.crypto.subtle
const utf8 = new TextEncoder()
const fromUtf8 = new TextDecoder()

const store = useNotesStore()
const passphrase = ref('')
const draft = ref('')
const stored = ref(null)
const unlocked = ref(false)
const busy = ref(false)
const error = ref('')
const lockedAt = ref(null)

onMounted(async () => {
  stored.value = await store.get(props.noteId)
  lockedAt.value = stored.value?.savedAt ?? null
})

async function noteKey(secret, salt) {
  const material = await subtle.importKey('raw', utf8.encode(secret), KDF_PARAMS.name, false, ['deriveKey'])
  return subtle.deriveKey(
    { ...KDF_PARAMS, salt },
    material,
    NOTE_CIPHER,
    false,
    ['encrypt', 'decrypt'],
  )
}

async function lock() {
  busy.value = true
  error.value = ''
  try {
    const salt = crypto.getRandomValues(new Uint8Array(16))
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const key = await noteKey(passphrase.value, salt)
    const sealed = await subtle.encrypt({ name: NOTE_CIPHER.name, iv }, key, utf8.encode(draft.value))
    const envelope = {
      v: ENVELOPE_VERSION,
      salt: toBase64(salt),
      iv: toBase64(iv),
      body: toBase64(new Uint8Array(sealed)),
      savedAt: Date.now(),
    }
    await store.put(props.noteId, envelope)
    stored.value = envelope
    lockedAt.value = envelope.savedAt
    unlocked.value = false
    draft.value = ''
  } catch (err) {
    console.error('[SecureNote] lock failed', err)
    error.value = 'Could not save this note. Nothing was written.'
  } finally {
    busy.value = false
  }
}

async function unlock() {
  if (!stored.value) return
  busy.value = true
  error.value = ''
  try {
    const { salt, iv, body } = stored.value
    const key = await noteKey(passphrase.value, fromBase64(salt))
    const plain = await subtle.decrypt({ name: NOTE_CIPHER.name, iv: fromBase64(iv) }, key, fromBase64(body))
    draft.value = fromUtf8.decode(plain)
    unlocked.value = true
  } catch {
    // AES-GCM rejects a wrong passphrase as an OperationError; don't leak which part failed.
    error.value = 'That passphrase does not open this note.'
  } finally {
    busy.value = false
  }
}

function formatTime(ms) {
  return new Date(ms).toLocaleString()
}
</script>

<style scoped>
.secure-note { display: grid; gap: 0.75rem; max-width: 42rem; }
.secure-note__head { display: flex; align-items: baseline; justify-content: space-between; }
.secure-note__stamp { color: var(--muted); font-size: 0.85rem; }
.secure-note__body { font-family: var(--font-mono); min-height: 12rem; }
.secure-note__actions { display: flex; gap: 0.5rem; }
.secure-note__error { color: var(--danger); }
</style>
