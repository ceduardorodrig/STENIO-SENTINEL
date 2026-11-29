"use strict";
const data = document.body.dataset;
const result = document.getElementById("result");
const go = document.getElementById("go");

function fromB64(text) {
  const plain = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(plain, (c) => c.charCodeAt(0));
}

function toB64(buffer) {
  const text = String.fromCharCode(...new Uint8Array(buffer));
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function approve() {
  go.disabled = true;
  result.textContent = "Waiting for the passkey...";
  try {
    const credential = await navigator.credentials.get({
      publicKey: {
        challenge: fromB64(data.challenge),
        rpId: data.rp,
        allowCredentials: data.credentials
          .split(" ")
          .filter(Boolean)
          .map((id) => ({ type: "public-key", id: fromB64(id) })),
        userVerification: "required",
        timeout: 120000,
      },
    });
    const answer = await fetch(location.pathname, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        credential_id: toB64(credential.rawId),
        authenticator_data: toB64(credential.response.authenticatorData),
        client_data_json: toB64(credential.response.clientDataJSON),
        signature: toB64(credential.response.signature),
      }),
    });
    const text = await answer.text();
    if (answer.ok) {
      result.textContent = "Approved.";
    } else {
      result.textContent = "Refused: " + text;
      go.disabled = false;
    }
  } catch (error) {
    result.textContent = "Not approved: " + error.message;
    go.disabled = false;
  }
}

if (go) {
  go.addEventListener("click", approve);
}
