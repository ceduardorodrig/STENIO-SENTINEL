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
      try {
        const parsed = JSON.parse(text);
        if (Array.isArray(parsed.results)) {
          const failed = parsed.results
            .filter((r) => !r.ok)
            .map((r) => r.act + ": " + (r.error || r.code));
          result.textContent =
            "Approved batch: " +
            parsed.applied +
            " applied, " +
            parsed.failed +
            " failed." +
            (failed.length ? " Failures: " + failed.join("; ") : "");
        } else {
          result.textContent = "Approved.";
        }
      } catch (_) {
        result.textContent = "Approved.";
      }
    } else {
      result.textContent = "Refused: " + text;
      go.disabled = false;
    }
  } catch (error) {
    result.textContent = "Not approved: " + error.message;
    go.disabled = false;
  }
}

async function revokeItem(button) {
  const itemId = button.dataset.item;
  if (!itemId) return;
  button.disabled = true;
  try {
    const answer = await fetch(
      location.pathname.replace(/\/+$/, "") + "/revoke/" + encodeURIComponent(itemId),
      { method: "POST" }
    );
    const text = await answer.text();
    if (!answer.ok) {
      result.textContent = "Could not revoke item: " + text;
      button.disabled = false;
      return;
    }
    const parsed = JSON.parse(text);
    const li = button.closest("li");
    if (li) li.remove();
    const digestEl = document.getElementById("batch-digest");
    if (digestEl && parsed.batch_sha256) {
      digestEl.textContent = parsed.batch_sha256;
    }
    if (parsed.challenge) {
      data.challenge = parsed.challenge;
    }
    if (parsed.remaining === 0 && go) {
      go.disabled = true;
      result.textContent = "All items revoked; batch rejected.";
    } else {
      result.textContent = "Item revoked. Batch digest updated.";
    }
  } catch (error) {
    result.textContent = "Could not revoke item: " + error.message;
    button.disabled = false;
  }
}

if (go) {
  go.addEventListener("click", approve);
}
for (const btn of document.querySelectorAll("button.revoke")) {
  btn.addEventListener("click", () => revokeItem(btn));
}
