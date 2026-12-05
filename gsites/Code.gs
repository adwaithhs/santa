/**
 * Secret Santa — Google Apps Script backend.
 *
 * The server only stores public data: participant names + Ed25519 public keys,
 * and the sealed-box ciphertexts. All crypto (scrypt key derivation, encryption,
 * decryption) happens in the browser, so passwords never leave the user's device.
 *
 * Storage: Script Properties (JSON). Fine for typical groups (~60 people).
 */

const PROPS = PropertiesService.getScriptProperties();

function doGet() {
  return HtmlService.createHtmlOutputFromFile('Index')
    .setTitle('Secret Santa')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1')
    // Required so Google Sites (or any page) can embed this in an iframe.
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}

// ---------- helpers (trailing _ = not callable from the client) ----------

function load_(key) {
  const v = PROPS.getProperty(key);
  return v ? JSON.parse(v) : [];
}

function save_(key, value) {
  PROPS.setProperty(key, JSON.stringify(value));
}

function withLock_(fn) {
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    return fn();
  } finally {
    lock.releaseLock();
  }
}

function isPublicKey_(b64) {
  try {
    return typeof b64 === 'string' && Utilities.base64Decode(b64).length === 32;
  } catch (e) {
    return false;
  }
}

// ---------- client-callable API (via google.script.run) ----------

function getState() {
  return { registry: load_('registry'), assignments: load_('assignments') };
}

function register(name, publicKeyB64) {
  name = String(name || '').trim();
  if (!name || name.length > 60) throw new Error('Please enter a name (max 60 characters).');
  if (!isPublicKey_(publicKeyB64)) throw new Error('Invalid public key.');

  return withLock_(function () {
    if (load_('assignments').length) throw new Error('Assignments already generated; registration is closed.');
    const registry = load_('registry');
    if (registry.some(function (e) { return e.name.toLowerCase() === name.toLowerCase(); })) {
      throw new Error('"' + name + '" is already registered.');
    }
    registry.push({ name: name, public_key_b64: publicKeyB64 });
    save_('registry', registry);
    return getState();
  });
}

function saveAssignments(assignments) {
  return withLock_(function () {
    if (load_('assignments').length) throw new Error('Assignments already generated.');
    const registry = load_('registry');
    if (registry.length < 3) throw new Error('At least 3 participants are required.');
    if (!Array.isArray(assignments) || assignments.length !== registry.length) {
      throw new Error('Assignment list does not match the registry.');
    }
    const names = registry.map(function (e) { return e.name; }).sort();
    const santas = assignments.map(function (a) { return a.santa; }).sort();
    if (JSON.stringify(names) !== JSON.stringify(santas)) {
      throw new Error('Assignment list does not match the registry (did someone register meanwhile?). Reload and retry.');
    }
    const clean = assignments.map(function (a) {
      if (typeof a.encrypted_receiver_b64 !== 'string' || a.encrypted_receiver_b64.length > 1000) {
        throw new Error('Bad ciphertext.');
      }
      return { santa: a.santa, encrypted_receiver_b64: a.encrypted_receiver_b64 };
    });
    save_('assignments', clean);
    return getState();
  });
}

/**
 * Reset everything. Run this from the Apps Script editor (Run ▶ clearAll).
 * Visitors calling it through the web app are rejected.
 */
function clearAll() {
  const active = Session.getActiveUser().getEmail();
  const owner = Session.getEffectiveUser().getEmail();
  if (!active || active !== owner) throw new Error('Only the owner can clear data.');
  PROPS.deleteProperty('registry');
  PROPS.deleteProperty('assignments');
}
