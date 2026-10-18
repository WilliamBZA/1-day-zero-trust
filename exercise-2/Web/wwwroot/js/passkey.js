// WebAuthn helpers for the sign-in page (LoginPasskey) and the enrolment page (RegisterPasskey).

// ── Base64url helpers ─────────────────────────────────────────────────────

function Base64UrlToBuffer(base64url) {
	const Base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
	const Binary = atob(Base64);
	return Uint8Array.from(Binary, c => c.charCodeAt(0)).buffer;
}

function BufferToBase64Url(buffer) {
	const Bytes = new Uint8Array(buffer);
	let Binary = '';
	Bytes.forEach(b => Binary += String.fromCharCode(b));
	return btoa(Binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

async function PostJson(url, body) {
	const Response = await fetch(url, {
		method:  'POST',
		headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
		body:    body === undefined ? undefined : JSON.stringify(body)
	});
	if (!Response.ok) {
		const IsText = (Response.headers.get('content-type') || '').startsWith('text/plain');
		const Detail = IsText ? await Response.text() : `${Response.status} ${Response.statusText}`;
		throw new Error(Detail);
	}
	return Response;
}

// ── Registration (signed-in user only) ────────────────────────────────────

export async function RegisterPasskey() {
	// 1. Ask the server for a challenge. The username comes from the session cookie.
	const Options = await (await PostJson('/Passkey/RegisterBegin')).json();

	// 2. Decode ArrayBuffer fields that arrived as base64url strings
	Options.challenge = Base64UrlToBuffer(Options.challenge);
	Options.user.id   = Base64UrlToBuffer(Options.user.id);
	if (Options.excludeCredentials) {
		Options.excludeCredentials = Options.excludeCredentials.map(c => ({ ...c, id: Base64UrlToBuffer(c.id) }));
	}

	// 3. Call the WebAuthn API — the authenticator creates a key pair for this origin
	const Credential = await navigator.credentials.create({ publicKey: Options });

	// 4. Encode the attestation back to base64url for the server
	const AttestationResponse = {
		id:    Credential.id,
		rawId: BufferToBase64Url(Credential.rawId),
		type:  Credential.type,
		response: {
			attestationObject: BufferToBase64Url(Credential.response.attestationObject),
			clientDataJSON:    BufferToBase64Url(Credential.response.clientDataJSON)
		}
	};

	// 5. Send to server (TODO 1) — validates the attestation and stores the public key
	await PostJson('/Passkey/RegisterComplete', AttestationResponse);
}

// ── Authentication (anonymous, from the sign-in page) ─────────────────────

export async function LoginPasskey(returnUrl) {
	// 1. Ask the server for an assertion challenge (no username — discoverable credential)
	const Options = await (await PostJson('/Passkey/LoginBegin')).json();

	// 2. Decode the challenge and any allowed credential IDs
	Options.challenge = Base64UrlToBuffer(Options.challenge);
	if (Options.allowCredentials) {
		Options.allowCredentials = Options.allowCredentials.map(c => ({ ...c, id: Base64UrlToBuffer(c.id) }));
	}

	// 3. Call the WebAuthn API — the browser lets the user pick a passkey for this origin
	const Assertion = await navigator.credentials.get({ publicKey: Options });

	// 4. Encode the assertion for the server
	const AssertionResponse = {
		id:    Assertion.id,
		rawId: BufferToBase64Url(Assertion.rawId),
		type:  Assertion.type,
		response: {
			authenticatorData: BufferToBase64Url(Assertion.response.authenticatorData),
			clientDataJSON:    BufferToBase64Url(Assertion.response.clientDataJSON),
			signature:         BufferToBase64Url(Assertion.response.signature),
			userHandle:        Assertion.response.userHandle ? BufferToBase64Url(Assertion.response.userHandle) : null
		}
	};

	// 5. Send to server (TODO 2 + 3) — sets the session cookie and returns { redirectUrl }
	const Query = returnUrl ? `?ReturnUrl=${encodeURIComponent(returnUrl)}` : '';
	return (await PostJson(`/Passkey/LoginComplete${Query}`, AssertionResponse)).json();
}
