let credential = null;
let publicKey = null;
let signatureData = null;

// Check WebAuthn support
if (!window.PublicKeyCredential) {
  document.body.innerHTML =
    '<div class="container"><h1>❌ WebAuthn Not Supported</h1><p>Your browser does not support WebAuthn. Please use a modern browser like Chrome, Firefox, Safari, or Edge.</p></div>';
}

async function createWebAuthnCredential() {
  const button = document.getElementById("createCredential");
  const status = document.getElementById("credentialStatus");
  const output = document.getElementById("credentialOutput");

  button.disabled = true;
  status.style.display = "block";
  status.className = "status info";
  status.textContent =
    "Creating credential... Please authenticate using your device.";

  try {
    // Generate a random challenge
    const challenge = new Uint8Array(32);
    crypto.getRandomValues(challenge);

    // Create the credential
    credential = await navigator.credentials.create({
      publicKey: {
        challenge,
        rp: {
          name: "WebAuthn Demo",
        },
        user: {
          id: new TextEncoder().encode("demo-user-123"),
          name: "demo@example.com",
          displayName: "Demo User",
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 }, // ES256
          { type: "public-key", alg: -257 }, // RS256
        ],
        authenticatorSelection: {
          userVerification: "preferred",
        },
        timeout: 60000,
        attestation: "direct",
      },
    });

    // Extract public key from credential
    const response = credential.response;
    const publicKeyBuffer = response.getPublicKey();

    if (publicKeyBuffer) {
      try {
        // First try to import as DER-encoded ECDSA (P-256)
        publicKey = await crypto.subtle.importKey(
          "spki",
          publicKeyBuffer,
          {
            name: "ECDSA",
            namedCurve: "P-256",
          },
          false,
          ["verify"]
        );
      } catch (error) {
        try {
          // If ECDSA fails, try RSA with proper hash algorithm
          publicKey = await crypto.subtle.importKey(
            "spki",
            publicKeyBuffer,
            {
              name: "RSASSA-PKCS1-v1_5",
              hash: "SHA-256",
            },
            false,
            ["verify"]
          );
        } catch (rsaError) {
          console.warn(
            "Could not import key as ECDSA or RSA:",
            error.message,
            rsaError.message
          );
          publicKey = null;
        }
      }
    }

    status.className = "status success";
    status.textContent = "✅ Credential created successfully!";

    output.style.display = "block";
    let outputText = `Credential ID: ${btoa(
      String.fromCharCode(...new Uint8Array(credential.rawId))
    )}\n\n`;

    if (publicKey) {
      try {
        outputText += `Public Key (JWK): ${JSON.stringify(
          await crypto.subtle.exportKey("jwk", publicKey),
          null,
          2
        )}\n\n`;
      } catch (exportError) {
        // Key is not extractable, show the raw buffer instead
        outputText += `Public Key: Imported successfully but not extractable (security feature)\n`;
        outputText += `Public Key (Raw Buffer): ${btoa(
          String.fromCharCode(...new Uint8Array(publicKeyBuffer))
        )}\n\n`;
      }
    } else {
      outputText += `Public Key: Could not import key\n\n`;
    }

    outputText += `Attestation Object: ${btoa(
      String.fromCharCode(...new Uint8Array(response.attestationObject))
    )}`;

    output.textContent = outputText;

    // Enable sign message button
    document.getElementById("signMessage").disabled = false;
  } catch (error) {
    status.className = "status error";
    status.textContent = `❌ Error creating credential: ${error.message}`;
    console.error("Credential creation error:", error);
  } finally {
    button.disabled = false;
  }
}

async function signMessage() {
  const button = document.getElementById("signMessage");
  const status = document.getElementById("signatureStatus");
  const output = document.getElementById("signatureOutput");
  const messageInput = document.getElementById("messageInput");

  if (!credential) {
    status.style.display = "block";
    status.className = "status error";
    status.textContent = "❌ Please create a credential first!";
    return;
  }

  button.disabled = true;
  status.style.display = "block";
  status.className = "status info";
  status.textContent = "Signing message... Please authenticate again.";

  try {
    const message = messageInput.value;
    const messageBuffer = new TextEncoder().encode(message);

    // Hash the message using SHA-256
    const messageHash = await crypto.subtle.digest("SHA-256", messageBuffer);

    // Create assertion options
    const assertionOptions = {
      publicKey: {
        challenge: messageHash, // Use message hash as challenge
        allowCredentials: [
          {
            id: credential.rawId,
            type: "public-key",
          },
        ],
        timeout: 60000,
        userVerification: "required",
      },
    };

    // Get assertion (signature)
    const assertion = await navigator.credentials.get(assertionOptions);

    // Extract signature data
    const authData = assertion.response.authenticatorData;
    const signature = assertion.response.signature;
    const clientDataJSON = assertion.response.clientDataJSON;

    signatureData = {
      credentialId: btoa(
        String.fromCharCode(...new Uint8Array(assertion.rawId))
      ),
      signature: btoa(String.fromCharCode(...new Uint8Array(signature))),
      authData: btoa(String.fromCharCode(...new Uint8Array(authData))),
      clientDataJSON: btoa(
        String.fromCharCode(...new Uint8Array(clientDataJSON))
      ),
      message: message,
      messageHash: btoa(String.fromCharCode(...new Uint8Array(messageHash))),
    };

    status.className = "status success";
    status.textContent = "✅ Message signed successfully!";

    output.style.display = "block";
    output.textContent = `Message: "${message}"\n\nSignature Data:\n${JSON.stringify(
      signatureData,
      null,
      2
    )}`;
  } catch (error) {
    status.className = "status error";
    status.textContent = `❌ Error signing message: ${error.message}`;
    console.error("Signing error:", error);
  } finally {
    button.disabled = false;
  }
}
