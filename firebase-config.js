/**
 * Subhas Sangha Club Kumarghat (ESTD. 1979 · Reg. No. 9807)
 * Official Firebase Configuration & Unified Integration Engine
 * Project ID: subhas-sangha-club-8cd6f
 *
 * Universal Module Definition (UMD): Operates natively in browser <script> tags,
 * compat SDKs, modular script loaders, and Node.js environments.
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    var exportsObj = factory();
    if (typeof window !== 'undefined') {
      for (var prop in exportsObj) {
        if (Object.prototype.hasOwnProperty.call(exportsObj, prop)) {
          window[prop] = exportsObj[prop];
        }
      }
    }
    root.SubhasSanghaFirebase = exportsObj;
  }
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // 1. Official Verified Firebase Web App Configuration
  var DEFAULT_CONFIG = {
    apiKey: "AIzaSyCM-FbG62d-m_RyPrsiruRYjylRQpBY7fE",
    authDomain: "subhas-sangha-club-8cd6f.firebaseapp.com",
    projectId: "subhas-sangha-club-8cd6f",
    storageBucket: "subhas-sangha-club-8cd6f.firebasestorage.app",
    messagingSenderId: "152489859298",
    appId: "1:152489859298:web:5dae97a2414221bc64e6bb",
    measurementId: "G-5Y8X5DKNZC"
  };

  // 2. Designated Official Club Administrator Email Registry
  var AUTHORIZED_ADMIN_EMAILS = [
    'admin@subhassangha.org',
    'contact@subhassangha.org',
    'subhassanghaadmin@gmail.com',
    'contactsubhassanghaadmin@gmail.com'
  ];

  var STORAGE_KEY_CONFIG = 'SS_FIREBASE_CONFIG';
  var STORAGE_KEY_API_KEY = 'SS_FIREBASE_API_KEY';

  /**
   * Retrieves the current active configuration, merging stored overrides if valid.
   */
  function getActiveFirebaseConfig() {
    var config = Object.assign({}, DEFAULT_CONFIG);
    if (typeof window !== 'undefined' && window.localStorage) {
      try {
        var storedConfigRaw = window.localStorage.getItem(STORAGE_KEY_CONFIG);
        if (storedConfigRaw) {
          var parsed = JSON.parse(storedConfigRaw);
          if (parsed && typeof parsed === 'object') {
            if (parsed.apiKey && typeof parsed.apiKey === 'string') config.apiKey = parsed.apiKey.trim();
            if (parsed.authDomain && typeof parsed.authDomain === 'string') config.authDomain = parsed.authDomain.trim();
            if (parsed.projectId && typeof parsed.projectId === 'string') config.projectId = parsed.projectId.trim();
            if (parsed.storageBucket && typeof parsed.storageBucket === 'string') config.storageBucket = parsed.storageBucket.trim();
            if (parsed.messagingSenderId && typeof parsed.messagingSenderId === 'string') config.messagingSenderId = parsed.messagingSenderId.trim();
            if (parsed.appId && typeof parsed.appId === 'string') config.appId = parsed.appId.trim();
            if (parsed.measurementId && typeof parsed.measurementId === 'string') config.measurementId = parsed.measurementId.trim();
          }
        }
        var storedApiKey = window.localStorage.getItem(STORAGE_KEY_API_KEY);
        if (storedApiKey && typeof storedApiKey === 'string' && storedApiKey.startsWith('AIzaSy')) {
          config.apiKey = storedApiKey.trim();
        }
      } catch (err) {
        console.warn('[Firebase Engine] Error reading saved config from localStorage:', err.message);
      }
    }
    return config;
  }

  /**
   * Validates a Firebase configuration object against the project requirements.
   */
  function validateFirebaseConfig(cfg) {
    var errors = [];
    if (!cfg || typeof cfg !== 'object') {
      return { valid: false, errors: ['Configuration must be a valid JavaScript or JSON object.'] };
    }

    // 1. API Key validation
    if (!cfg.apiKey || typeof cfg.apiKey !== 'string') {
      errors.push('Firebase Web API Key is required.');
    } else {
      var key = cfg.apiKey.trim();
      if (!key.startsWith('AIzaSy')) {
        errors.push("API Key must be a valid Google Firebase Web API Key (must start with 'AIzaSy').");
      }
      if (key.length < 30) {
        errors.push('API Key appears incomplete or truncated (minimum 30 characters required).');
      }
      if (key.includes('...') || key.toUpperCase().includes('YOUR') || key.includes('KEY_HERE')) {
        errors.push('Placeholder tokens found in API Key. Please supply a real API key.');
      }
    }

    // 2. Project ID validation
    if (!cfg.projectId || typeof cfg.projectId !== 'string') {
      errors.push('Project ID is required.');
    } else {
      var proj = cfg.projectId.trim();
      if (proj !== 'subhas-sangha-club-8cd6f') {
        errors.push("Target Project ID mismatch: expected 'subhas-sangha-club-8cd6f', but got '" + proj + "'.");
      }
    }

    // 3. Auth Domain validation
    if (cfg.authDomain && typeof cfg.authDomain === 'string') {
      if (!cfg.authDomain.endsWith('.firebaseapp.com')) {
        errors.push("Auth Domain must end with '.firebaseapp.com' (e.g., 'subhas-sangha-club-8cd6f.firebaseapp.com').");
      }
    }

    // 4. App ID validation
    if (cfg.appId && typeof cfg.appId === 'string') {
      if (!cfg.appId.includes(':web:')) {
        errors.push("App ID must be a valid Firebase Web App ID (format: '1:152489859298:web:...').");
      }
    }

    return {
      valid: errors.length === 0,
      errors: errors
    };
  }

  /**
   * Robust parser that accepts JSON strings, JS object snippets (e.g. const firebaseConfig = {...}),
   * or key-value structures.
   */
  function parseFirebaseSnippet(str) {
    if (!str || typeof str !== 'string') {
      throw new Error('Configuration input is empty.');
    }
    var cleaned = str.trim();

    // Strip leading var/let/const assignment if present
    var eqIdx = cleaned.indexOf('=');
    if (eqIdx !== -1 && /^(const|var|let)\s+/i.test(cleaned.slice(0, eqIdx).trim())) {
      cleaned = cleaned.slice(eqIdx + 1).trim();
      if (cleaned.endsWith(';')) cleaned = cleaned.slice(0, -1).trim();
    }

    // 1. Try standard JSON.parse first
    try {
      return JSON.parse(cleaned);
    } catch (e1) {
      // 2. Try evaluating isolated object literal safely
      try {
        if (cleaned.startsWith('{') && cleaned.endsWith('}')) {
          var fn = new Function('return (' + cleaned + ');');
          var res = fn();
          if (res && typeof res === 'object') return res;
        }
      } catch (e2) {
        // 3. Regex quotation repair fallback
        try {
          var sanitized = cleaned
            .replace(/\/\*[\s\S]*?\*\/|([^:]|^)\/\/.*$/gm, '')
            .replace(/([{,]\s*)([a-zA-Z0-9_$]+)\s*:/g, '$1"$2":')
            .replace(/'([^'\\]*(\\.[^'\\]*)*)'/g, '"$1"')
            .replace(/,\s*([}\]])/g, '$1');
          return JSON.parse(sanitized);
        } catch (e3) {
          throw new Error('Invalid Firebase configuration format: ' + e1.message);
        }
      }
      throw new Error('Invalid Firebase configuration format: ' + e1.message);
    }
  }

  /**
   * Tests live network connectivity to Firebase Authentication & Project endpoint.
   */
  async function testFirebaseConnection(candidateConfig) {
    var cfg = candidateConfig || getActiveFirebaseConfig();
    var val = validateFirebaseConfig(cfg);
    if (!val.valid) {
      return {
        success: false,
        error: val.errors.join(' | ')
      };
    }

    try {
      // Direct verification via Google Identity Toolkit API for project & apiKey
      var url = 'https://identitytoolkit.googleapis.com/v1/accounts:createAuthUri?key=' +
                encodeURIComponent(cfg.apiKey);

      var resp = await fetch(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json'
        },
        body: JSON.stringify({
          identifier: 'admin@subhassangha.org',
          continueUri: 'https://' + cfg.projectId + '.firebaseapp.com'
        })
      });

      var data = null;
      try {
        data = await resp.json();
      } catch (e) {
        data = null;
      }

      if (resp.ok) {
        return {
          success: true,
          status: resp.status,
          projectId: cfg.projectId,
          message: "Connection verified! Firebase project '" + cfg.projectId + "' and Web API Key are active and responsive."
        };
      } else {
        var errMsg = (data && data.error && data.error.message) ? data.error.message : ('HTTP ' + resp.status + ' ' + resp.statusText);
        if (errMsg === 'API_KEY_INVALID' || (errMsg && errMsg.includes('API key not valid'))) {
          errMsg = "The Firebase Web API Key is invalid or expired for project '" + cfg.projectId + "'.";
        } else if (errMsg === 'PROJECT_NOT_FOUND') {
          errMsg = "Firebase project '" + cfg.projectId + "' was not found on Google Cloud.";
        }
        return {
          success: false,
          status: resp.status,
          error: errMsg
        };
      }
    } catch (netErr) {
      // Check if SDK instance is online and can test via auth
      if (typeof window !== 'undefined' && window.firebase && window.firebase.auth) {
        try {
          await window.firebase.auth().fetchSignInMethodsForEmail('admin@subhassangha.org');
          return {
            success: true,
            status: 200,
            projectId: cfg.projectId,
            message: "Connection verified via Firebase SDK for project '" + cfg.projectId + "'."
          };
        } catch (sdkErr) {
          if (sdkErr.code === 'auth/network-request-failed') {
            return {
              success: false,
              error: 'Network Error: Unable to reach Google Firebase servers. Please verify your internet connection.'
            };
          }
          if (sdkErr.code === 'auth/api-key-not-valid-please-pass-a-valid-api-key') {
            return {
              success: false,
              error: 'Firebase Web API Key is invalid. Please copy the key from Firebase Console (Project Settings -> Your apps -> Web app).'
            };
          }
          // Any other SDK error (like method not allowed, etc.) proves the endpoint connected
          return {
            success: true,
            status: 200,
            projectId: cfg.projectId,
            message: "Firebase connection established for project '" + cfg.projectId + "': " + sdkErr.message
          };
        }
      }
      return {
        success: false,
        error: 'Network connectivity failure: ' + netErr.message + '. Please check your internet connection.'
      };
    }
  }

  /**
   * Initializes or updates the Firebase Compat SDK instance.
   */
  function initFirebaseApp(overrideConfig) {
    var config = overrideConfig || getActiveFirebaseConfig();
    var val = validateFirebaseConfig(config);

    if (typeof window === 'undefined' || typeof window.firebase === 'undefined') {
      return null;
    }

    var fb = window.firebase;
    var app = null;

    try {
      if (fb.apps && fb.apps.length > 0) {
        app = fb.app();
      } else if (val.valid) {
        app = fb.initializeApp(config);
      }
    } catch (e) {
      console.warn('[Firebase Engine] SDK Initialization note:', e.message);
      if (fb.apps && fb.apps.length > 0) app = fb.app();
    }

    // Expose convenient globals
    if (typeof window !== 'undefined') {
      window.firebaseConfig = config;
      window.firebaseApp = app;
      if (app && app.auth) window.firebaseAuth = app.auth();
      if (app && app.firestore) window.firebaseDb = app.firestore();
      if (app && app.storage) window.firebaseStorage = app.storage();
      if (app && app.analytics) {
        try { window.firebaseAnalytics = app.analytics(); } catch (e) {}
      }
    }

    return app;
  }

  /**
   * Validates and saves Firebase configuration at runtime.
   * Accepts:
   *  - String API Key (e.g. "AIzaSy...")
   *  - String JSON or JS snippet
   *  - Object with configuration properties
   */
  async function saveFirebaseWebConfig(input) {
    if (!input) {
      throw new Error('No configuration data provided.');
    }

    var newConfig = Object.assign({}, getActiveFirebaseConfig());

    if (typeof input === 'string') {
      var trimmed = input.trim();
      if (trimmed.startsWith('{') || /^(const|var|let)\s+/i.test(trimmed)) {
        var parsedObj = parseFirebaseSnippet(trimmed);
        Object.assign(newConfig, parsedObj);
      } else if (trimmed.startsWith('AIzaSy')) {
        newConfig.apiKey = trimmed;
      } else {
        // Try parsing JSON
        var parsed = parseFirebaseSnippet(trimmed);
        Object.assign(newConfig, parsed);
      }
    } else if (typeof input === 'object') {
      Object.assign(newConfig, input);
    } else {
      throw new Error('Unsupported configuration format.');
    }

    // Force strict project id
    newConfig.projectId = 'subhas-sangha-club-8cd6f';
    if (!newConfig.authDomain) newConfig.authDomain = 'subhas-sangha-club-8cd6f.firebaseapp.com';
    if (!newConfig.storageBucket) newConfig.storageBucket = 'subhas-sangha-club-8cd6f.firebasestorage.app';

    // Validate
    var validation = validateFirebaseConfig(newConfig);
    if (!validation.valid) {
      throw new Error(validation.errors.join(' | '));
    }

    // Save to localStorage
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(STORAGE_KEY_CONFIG, JSON.stringify(newConfig));
      window.localStorage.setItem(STORAGE_KEY_API_KEY, newConfig.apiKey);
    }

    // Reinitialize or delete existing app to reload new config
    if (typeof window !== 'undefined' && window.firebase && window.firebase.apps && window.firebase.apps.length > 0) {
      try {
        await window.firebase.app().delete();
      } catch (delErr) {
        console.warn('[Firebase Engine] Note restarting app instance:', delErr.message);
      }
    }

    initFirebaseApp(newConfig);
    return { success: true, config: newConfig };
  }

  /**
   * Clears saved custom configuration and resets to defaults.
   */
  async function resetFirebaseConfig() {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.removeItem(STORAGE_KEY_CONFIG);
      window.localStorage.removeItem(STORAGE_KEY_API_KEY);
    }
    if (typeof window !== 'undefined' && window.firebase && window.firebase.apps && window.firebase.apps.length > 0) {
      try {
        await window.firebase.app().delete();
      } catch (delErr) {}
    }
    var clean = Object.assign({}, DEFAULT_CONFIG);
    initFirebaseApp(clean);
    return { success: true, config: clean };
  }

  /**
   * Checks whether the current active configuration is valid.
   */
  function isFirebaseConfigured() {
    var cfg = getActiveFirebaseConfig();
    return validateFirebaseConfig(cfg).valid;
  }

  /**
   * Verifies if an email address belongs to the designated club administrators.
   */
  function isEmailAuthorized(email) {
    if (!email || typeof email !== 'string') return false;
    var norm = email.trim().toLowerCase();
    return AUTHORIZED_ADMIN_EMAILS.indexOf(norm) !== -1;
  }

  // Auto-initialize when loaded in browser
  var activeConfig = getActiveFirebaseConfig();
  if (typeof window !== 'undefined') {
    window.firebaseConfig = activeConfig;
    if (typeof window.firebase !== 'undefined') {
      initFirebaseApp(activeConfig);
    }
  }

  return {
    firebaseConfig: activeConfig,
    DEFAULT_CONFIG: DEFAULT_CONFIG,
    AUTHORIZED_ADMIN_EMAILS: AUTHORIZED_ADMIN_EMAILS,
    getActiveFirebaseConfig: getActiveFirebaseConfig,
    validateFirebaseConfig: validateFirebaseConfig,
    parseFirebaseSnippet: parseFirebaseSnippet,
    testFirebaseConnection: testFirebaseConnection,
    initFirebaseApp: initFirebaseApp,
    initFirebaseAuth: initFirebaseApp, // Alias for backward compatibility
    saveFirebaseWebConfig: saveFirebaseWebConfig,
    resetFirebaseConfig: resetFirebaseConfig,
    isFirebaseConfigured: isFirebaseConfigured,
    isEmailAuthorized: isEmailAuthorized
  };
}));