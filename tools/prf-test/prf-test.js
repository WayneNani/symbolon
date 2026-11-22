// Symbolon PRF availability test (AP 0.6). No network, no storage beyond this page's lifetime.
"use strict";

const out = document.getElementById("out");
const btnCreate = document.getElementById("create");
const btnAssert = document.getElementById("assert");
const btnAgain = document.getElementById("again");

let credentialId = null;
let firstOutput = null;
const prfInput = new TextEncoder().encode("symbolon/v1/prf-test");

function log(line) {
  out.textContent += line + "\n";
}

function hex(buf) {
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function rand(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

log("Plattform: " + navigator.platform + " | UA: " + navigator.userAgent);
if (!window.PublicKeyCredential) {
  log("WebAuthn nicht verfügbar.");
  btnCreate.disabled = true;
}

btnCreate.addEventListener("click", async () => {
  try {
    const cred = await navigator.credentials.create({
      publicKey: {
        rp: { name: "Symbolon PRF-Test" },
        user: { id: rand(16), name: "prf-test", displayName: "PRF-Test" },
        challenge: rand(32),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        extensions: { prf: { eval: { first: prfInput } } },
      },
    });
    credentialId = cred.rawId;
    const ext = cred.getClientExtensionResults();
    log("Passkey angelegt. Authenticator-Anbindung: " + (cred.authenticatorAttachment || "unbekannt"));
    log("PRF bei Registrierung aktiviert: " + (ext.prf && ext.prf.enabled === true ? "ja" : "nein/unbekannt"));
    if (ext.prf && ext.prf.results && ext.prf.results.first) {
      log("PRF-Ausgabe schon bei Registrierung: ja");
    }
    btnAssert.disabled = false;
  } catch (e) {
    log("Fehler beim Anlegen: " + e.name + " " + e.message);
  }
});

async function assertOnce(label) {
  try {
    const cred = await navigator.credentials.get({
      publicKey: {
        challenge: rand(32),
        allowCredentials: credentialId ? [{ type: "public-key", id: credentialId }] : [],
        userVerification: "required",
        extensions: { prf: { eval: { first: prfInput } } },
      },
    });
    const ext = cred.getClientExtensionResults();
    if (!ext.prf || !ext.prf.results || !ext.prf.results.first) {
      log(label + ": PRF-Ausgabe: NEIN (Gerät oder Browser unterstützt PRF nicht)");
      return null;
    }
    const value = hex(ext.prf.results.first);
    log(label + ": PRF-Ausgabe: ja (" + (ext.prf.results.first.byteLength) + " Byte), Fingerabdruck " + value.slice(0, 8));
    return value;
  } catch (e) {
    log(label + ": Fehler: " + e.name + " " + e.message);
    return null;
  }
}

btnAssert.addEventListener("click", async () => {
  firstOutput = await assertOnce("Anmeldung 1");
  btnAgain.disabled = firstOutput === null;
});

btnAgain.addEventListener("click", async () => {
  const second = await assertOnce("Anmeldung 2");
  if (second !== null) {
    log("Stabil (gleicher Wert): " + (second === firstOutput ? "ja" : "NEIN"));
  }
});
