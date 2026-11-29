"use strict";
const rp = document.body.dataset.rp;
const result = document.getElementById("result");
const entry = document.getElementById("entry");
const go = document.getElementById("go");

function bytes(buffer) {
  return String.fromCharCode(...new Uint8Array(buffer));
}

function toB64Url(buffer) {
  return btoa(bytes(buffer)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function enroll() {
  go.disabled = true;
  try {
    const credential = await navigator.credentials.create({
      publicKey: {
        rp: { id: rp, name: "Stenio owner grants" },
        user: {
          id: crypto.getRandomValues(new Uint8Array(16)),
          name: "owner",
          displayName: "Owner",
        },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { userVerification: "required" },
        attestation: "none",
      },
    });
    const key = credential.response.getPublicKey();
    const flags = new Uint8Array(credential.response.getAuthenticatorData())[32];
    const synced = (flags & 0x08) !== 0;
    const hash = await crypto.subtle.digest("SHA-256", key);
    const print = "SHA256:" + btoa(bytes(hash)).replace(/=+$/, "");
    entry.textContent = [
      "[[signer]]",
      'name = "phone"',
      'kind = "webauthn"',
      'public_key = "' + btoa(bytes(key)) + '"',
      'credential_id = "' + toB64Url(credential.rawId) + '"',
      "allow_synced = " + synced,
    ].join("\n");
    result.textContent =
      "Fingerprint: " +
      print +
      (synced
        ? ". This passkey can be SYNCED to other devices: keep allow_synced = true only if" +
          " no computer that runs agents is signed in to its provider."
        : ". This passkey stays on this device.");
  } catch (error) {
    result.textContent = "Not created: " + error.message;
    go.disabled = false;
  }
}

go.addEventListener("click", enroll);
