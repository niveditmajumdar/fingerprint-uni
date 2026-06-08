// ── public/js/fp-client.js ─────────────────────────────────────────────────

let fpPromise = null;

async function getFingerprintData() {
  try {
    if (!fpPromise) {
      if (!window.FP_PUBLIC_KEY || window.FP_PUBLIC_KEY === '__FP_PUBLIC_KEY__') {
         throw new Error("Public API key is missing. Check your .env file and server.js routing.");
      }

      // Strip hidden newlines, spaces, or carriage returns from the .env file
      const cleanApiKey = window.FP_PUBLIC_KEY.trim();

      // Use the v4 start() function instead of the deprecated load() function
      fpPromise = import(`https://fpjscdn.net/v4/${cleanApiKey}`)
        .then(FingerprintJS => FingerprintJS.start({
          apiKey: cleanApiKey,
          cacheLocation: 'sessionStorage',
          cacheTimeInSeconds: 3600 // Cache for 1 hour
        }));
    }

    const fp = await fpPromise;
    const result = await fp.get();

    // Strict Sealed Client Results Validation
    if (!result.sealed_result || typeof result.sealed_result.base64 !== 'function') {
      throw new Error('Sealed Client Results not active. You must enable the encryption key in your Fingerprint Dashboard.');
    }

    return {
      visitorId: result.visitorId,
      requestId: result.requestId,
      sealedResult: result.sealed_result.base64()
    };

  } catch (error) {
    const isFpError = error.name === 'FingerprintError' || 
                      (typeof window.FP !== 'undefined' && window.FP.isFingerprintError && window.FP.isFingerprintError(error));

    const errorMessage = isFpError ? `[Fingerprint Error ${error.code}]: ${error.message}` : error.message;
    console.error("FP Validation Failed:", errorMessage);

    if (typeof showToast === 'function') {
      showToast('Validation Failed', errorMessage, 'error');
    } else {
      alert(errorMessage);
    }
    
    return null; 
  }
}

// Make accessible globally
window.getFingerprintData = getFingerprintData;