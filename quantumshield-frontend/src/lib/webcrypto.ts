// Browser-side AES-GCM, using the built-in Web Crypto API (window.crypto.subtle).
// No library needed -- every modern browser ships this natively.
//
// WHY this file exists at all:
// The secure-chat backend (SecureChatHandler) broadcasts every message as
// AES-GCM ciphertext. To *read* a message the client must decrypt it. We
// could POST the ciphertext back to /crypto/aes/decrypt, but that would be
// a terrible design to demo: the plaintext would travel back over the
// network, and the server would see every message in the clear -- which
// defeats the entire point of end-to-end encryption. Decrypting locally
// keeps plaintext on the client, where it belongs.
//
// The wire format is dictated by the Java side (AesService):
//   algorithm : AES-256-GCM
//   key       : 32 raw bytes, Base64-encoded
//   iv        : 12 raw bytes, Base64-encoded
//   ciphertext: Base64( encrypted bytes || 16-byte GCM auth tag )
//
// That last line is the subtle part worth understanding: Java's
// Cipher.doFinal() APPENDS the GCM authentication tag to the ciphertext,
// and Web Crypto's decrypt() expects the tag in exactly that same trailing
// position. The two are byte-for-byte compatible, so no manual tag
// splitting is required. If they had disagreed, we'd have had to slice the
// last 16 bytes off ourselves.

const GCM_TAG_LENGTH_BITS = 128 // must match TAG_LENGTH_BITS in AesService.java

function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

// Turns the Base64 room key handed to us by the server into a CryptoKey
// object. Web Crypto deliberately refuses to work with raw byte arrays --
// you must "import" them first, which is where you declare what the key is
// allowed to be used for ('decrypt' only, here -- the client never encrypts;
// the server does that).
export async function importAesKey(base64Key: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    base64ToBytes(base64Key) as BufferSource,
    { name: 'AES-GCM' },
    false, // not extractable -- the key can't be read back out of this object
    ['decrypt'],
  )
}

// Returns the decrypted UTF-8 string, or throws if the ciphertext was
// tampered with. That throw is a FEATURE, not a nuisance: GCM is an
// "authenticated" cipher, meaning it verifies the auth tag before handing
// back any plaintext. Flip a single bit anywhere in the ciphertext and this
// rejects the whole message instead of returning corrupted text. A
// non-authenticated mode like AES-CBC would happily return garbage.
export async function decryptAesGcm(
  key: CryptoKey,
  cipherTextBase64: string,
  ivBase64: string,
): Promise<string> {
  const plainBuffer = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: base64ToBytes(ivBase64) as BufferSource,
      tagLength: GCM_TAG_LENGTH_BITS,
    },
    key,
    base64ToBytes(cipherTextBase64) as BufferSource,
  )

  return new TextDecoder().decode(plainBuffer)
}
