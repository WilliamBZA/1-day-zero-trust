// ── Base64url helpers ─────────────────────────────────────────────────────

function base64UrlToBuffer(base64url) {
    const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(base64);
    return Uint8Array.from(bin, c => c.charCodeAt(0)).buffer;
}

function bufferToBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let bin = '';
    bytes.forEach(b => bin += String.fromCharCode(b));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

// ── Registration ──────────────────────────────────────────────────────────

export async function registerPasskey(username) {
    // 1. Ask the server for a challenge
    const beginRes = await fetch('/Passkey/RegisterBegin', {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ username })
    });
    if (!beginRes.ok) throw new Error(`RegisterBegin failed: ${beginRes.statusText}`);

    const options = await beginRes.json();

    // 2. Decode ArrayBuffer fields that arrived as base64url strings
    options.challenge = base64UrlToBuffer(options.challenge);
    options.user.id   = base64UrlToBuffer(options.user.id);
    if (options.excludeCredentials) {
        options.excludeCredentials = options.excludeCredentials.map(c => ({
            ...c,
            id: base64UrlToBuffer(c.id)
        }));
    }

    // 3. Call the WebAuthn API
    const credential = await navigator.credentials.create({ publicKey: options });

    // 4. Encode response back to base64url for the server
    const attestationResponse = {
        id:    credential.id,
        rawId: bufferToBase64Url(credential.rawId),
        type:  credential.type,
        response: {
            attestationObject: bufferToBase64Url(credential.response.attestationObject),
            clientDataJSON:    bufferToBase64Url(credential.response.clientDataJSON)
        }
    };

    // 5. Send to server (TODO 1)
    const completeRes = await fetch('/Passkey/RegisterComplete', {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify(attestationResponse)
    });
    if (!completeRes.ok) {
        const err = await completeRes.text();
        throw new Error(`RegisterComplete failed: ${err}`);
    }
}

// ── Authentication ────────────────────────────────────────────────────────

export async function loginPasskey(username) {
    // 1. Ask the server for an assertion challenge
    const beginRes = await fetch('/Passkey/LoginBegin', {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ username })
    });
    if (!beginRes.ok) throw new Error(`LoginBegin failed: ${beginRes.statusText}`);

    const options = await beginRes.json();

    // 2. Decode challenge and allowed credential IDs
    options.challenge = base64UrlToBuffer(options.challenge);
    if (options.allowCredentials) {
        options.allowCredentials = options.allowCredentials.map(c => ({
            ...c,
            id: base64UrlToBuffer(c.id)
        }));
    }

    // 3. Call the WebAuthn API
    const assertion = await navigator.credentials.get({ publicKey: options });

    // 4. Encode response for the server
    const assertionResponse = {
        id:    assertion.id,
        rawId: bufferToBase64Url(assertion.rawId),
        type:  assertion.type,
        response: {
            authenticatorData: bufferToBase64Url(assertion.response.authenticatorData),
            clientDataJSON:    bufferToBase64Url(assertion.response.clientDataJSON),
            signature:         bufferToBase64Url(assertion.response.signature),
            userHandle:        assertion.response.userHandle
                                   ? bufferToBase64Url(assertion.response.userHandle)
                                   : null
        }
    };

    // 5. Send to server (TODO 2 + 3) — sets a session cookie and returns { redirectUrl }
    const completeRes = await fetch('/Passkey/LoginComplete', {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify(assertionResponse)
    });
    if (!completeRes.ok) {
        const err = await completeRes.text();
        throw new Error(`LoginComplete failed: ${err}`);
    }

    return completeRes.json(); // { redirectUrl }
}
