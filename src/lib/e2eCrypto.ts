import type { CryptoEnvelopeTrace } from '../types/forensics';

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

class E2ECryptoClient {
  private sessionId: string | null = null;
  private aesKey: CryptoKey | null = null;
  private lastTrace: CryptoEnvelopeTrace | null = null;

  isSupported(): boolean {
    return typeof window !== 'undefined' && Boolean(window.crypto?.subtle);
  }

  getLastTrace(): CryptoEnvelopeTrace | null {
    return this.lastTrace;
  }

  getSessionId(): string | null {
    return this.sessionId;
  }

  async ensureSession(): Promise<{ sessionId: string; aesKey: CryptoKey } | null> {
    if (!this.isSupported()) return null;
    if (this.sessionId && this.aesKey) {
      return { sessionId: this.sessionId, aesKey: this.aesKey };
    }

    const clientPair = await window.crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveKey']
    );
    const clientPublicJwk = await window.crypto.subtle.exportKey('jwk', clientPair.publicKey);

    const resp = await fetch('/api/crypto/handshake', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ clientPublicJwk }),
    });
    if (!resp.ok) {
      throw new Error('Cryptographic session handshake failed');
    }
    const data = (await resp.json()) as {
      sessionId: string;
      serverPublicJwk: JsonWebKey;
    };

    const serverPubKey = await window.crypto.subtle.importKey(
      'jwk',
      data.serverPublicJwk,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );

    const aesKey = await window.crypto.subtle.deriveKey(
      { name: 'ECDH', public: serverPubKey },
      clientPair.privateKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );

    this.sessionId = data.sessionId;
    this.aesKey = aesKey;
    return { sessionId: data.sessionId, aesKey };
  }

  async postEncrypted<T>(url: string, payload: unknown): Promise<T> {
    const session = await this.ensureSession();
    if (!session) {
      const resp = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const json = await resp.json();
      if (!resp.ok) throw new Error(json.error || 'Request failed');
      return json as T;
    }

    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(JSON.stringify(payload));
    const encryptedBuffer = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      session.aesKey,
      encoded
    );

    const ivB64 = toBase64(iv);
    const ciphertextB64 = toBase64(new Uint8Array(encryptedBuffer));

    this.lastTrace = {
      sessionId: session.sessionId,
      algorithm: 'ECDH P-256 + AES-256-GCM',
      ivPreview: ivB64.slice(0, 12) + '...',
      ciphertextBytes: encryptedBuffer.byteLength,
      timestamp: new Date().toISOString(),
    };

    let resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        encrypted: true,
        sessionId: session.sessionId,
        iv: ivB64,
        ciphertext: ciphertextB64,
      }),
    });

    // If server restarted and evicted session, re-handshake once cleanly
    if (resp.status === 400) {
      const errBody = await resp.clone().json().catch(() => ({}));
      if (typeof errBody.error === 'string' && errBody.error.includes('Encrypted session')) {
        this.sessionId = null;
        this.aesKey = null;
        return this.postEncrypted<T>(url, payload);
      }
    }

    const body = await resp.json();
    if (!resp.ok) {
      throw new Error(body.error || 'Encrypted request failed');
    }

    if (body.encrypted && body.envelope) {
      const respIv = fromBase64(body.envelope.iv);
      const respCiphertext = fromBase64(body.envelope.ciphertext);
      const decrypted = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: new Uint8Array(respIv) },
        session.aesKey,
        new Uint8Array(respCiphertext)
      );
      return JSON.parse(new TextDecoder().decode(decrypted)) as T;
    }

    return body as T;
  }
}

export const cryptoClient = new E2ECryptoClient();
