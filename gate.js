// Password gate of the Hero's Vellum web app (deploy/web-gate).
//
// Derives the key from the password (PBKDF2-SHA256 -> AES-256-GCM, WebCrypto),
// checks it against salt.json, stores it (non-extractable CryptoKey) in this
// origin's IndexedDB for gate-sw.js, registers gate-sw.js and opens ./app/.
//
// "Remember on this device" off: the stored key is tied to a session cookie;
// gate-sw.js and this page throw the key away once that cookie is gone (the
// browser was closed). Open ./?lock to forget the key on this device.
(function () {
  "use strict";

  var DB_NAME = "hv-gate";
  var STORE = "keys";
  var RECORD = "key";
  var COOKIE = "hv_gate_session";
  var CHECK_AAD = "hv-gate:check";
  var CHECK_PLAINTEXT = "hero's vellum gate v1";

  var form = document.getElementById("gate-form");
  var input = document.getElementById("password");
  var remember = document.getElementById("remember");
  var button = document.getElementById("unlock");
  var message = document.getElementById("message");
  var basePath = new URL("./", location.href).pathname;

  function show(text, isError) {
    message.textContent = text || "";
    message.className = isError ? "message error" : "message";
  }

  function busy(on) {
    button.disabled = on;
    input.disabled = on;
    remember.disabled = on;
  }

  function fromB64(s) {
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function openDb() {
    return new Promise(function (resolve, reject) {
      var req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = function () { req.result.createObjectStore(STORE); };
      req.onsuccess = function () { resolve(req.result); };
      req.onerror = function () { reject(req.error); };
    });
  }

  function dbOp(mode, fn) {
    return openDb().then(function (db) {
      return new Promise(function (resolve, reject) {
        var tx = db.transaction(STORE, mode);
        var req = fn(tx.objectStore(STORE));
        tx.oncomplete = function () { db.close(); resolve(req && req.result); };
        tx.onerror = tx.onabort = function () { db.close(); reject(tx.error); };
      });
    });
  }

  function getRecord() { return dbOp("readonly", function (s) { return s.get(RECORD); }); }
  function putRecord(r) { return dbOp("readwrite", function (s) { return s.put(r, RECORD); }); }
  function deleteRecord() { return dbOp("readwrite", function (s) { return s.delete(RECORD); }); }

  function getCookie(name) {
    var parts = document.cookie ? document.cookie.split("; ") : [];
    for (var i = 0; i < parts.length; i++) {
      var eq = parts[i].indexOf("=");
      if (parts[i].slice(0, eq) === name) return parts[i].slice(eq + 1);
    }
    return null;
  }

  function cookieAttrs() {
    return "; path=" + basePath + "; SameSite=Strict" +
      (location.protocol === "https:" ? "; Secure" : "");
  }

  function setSessionCookie(token) {
    // No Expires/Max-Age: a session cookie, gone when the browser closes.
    document.cookie = COOKIE + "=" + token + cookieAttrs();
  }

  function clearSessionCookie() {
    document.cookie = COOKIE + "=; Max-Age=0" + cookieAttrs();
  }

  function randomToken() {
    var b = crypto.getRandomValues(new Uint8Array(16));
    return Array.prototype.map.call(b, function (x) {
      return ("0" + x.toString(16)).slice(-2);
    }).join("");
  }

  function loadParams() {
    return fetch("salt.json", { cache: "no-cache" }).then(function (r) {
      if (!r.ok) throw new Error("salt.json: HTTP " + r.status);
      return r.json();
    });
  }

  function deriveKey(password, params) {
    var enc = new TextEncoder();
    return crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false,
      ["deriveKey"]).then(function (base) {
      return crypto.subtle.deriveKey(
        { name: "PBKDF2", hash: "SHA-256", salt: fromB64(params.salt),
          iterations: params.iterations },
        base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    });
  }

  // Resolves true when the key opens the key-check of this build.
  function checkKey(key, params) {
    var blob = fromB64(params.check);
    return crypto.subtle.decrypt(
      { name: "AES-GCM", iv: blob.subarray(0, 12),
        additionalData: new TextEncoder().encode(CHECK_AAD) },
      key, blob.subarray(12)).then(function (plain) {
      return new TextDecoder().decode(plain) === CHECK_PLAINTEXT;
    }, function () { return false; });
  }

  function registerWorker() {
    return navigator.serviceWorker.register("gate-sw.js", { scope: "./" })
      .then(function () { return navigator.serviceWorker.ready; })
      .then(function (reg) {
        if (reg.active) reg.active.postMessage({ type: "key-changed" });
        return reg;
      });
  }

  function openApp() {
    var next = new URLSearchParams(location.search).get("next");
    var target = new URL("app/", location.href);
    if (next) {
      var n = new URL(next, location.href);
      if (n.origin === location.origin && n.pathname.indexOf(target.pathname) === 0) {
        target = n;
      }
    }
    location.replace(target.href);
  }

  function forget() {
    clearSessionCookie();
    return deleteRecord().catch(function () {}).then(function () {
      return navigator.serviceWorker && navigator.serviceWorker.getRegistration("./");
    }).then(function (reg) {
      if (reg && reg.active) reg.active.postMessage({ type: "key-changed" });
    });
  }

  // A stored key that is still allowed and still opens this build.
  function storedKey(params) {
    return getRecord().then(function (rec) {
      if (!rec || !rec.key) return null;
      if (!rec.persist && getCookie(COOKIE) !== rec.token) return forget().then(function () { return null; });
      return checkKey(rec.key, params).then(function (ok) {
        if (ok) return rec;
        return forget().then(function () { return null; });
      });
    }).catch(function () { return null; });
  }

  function start() {
    if (!("serviceWorker" in navigator) || !window.crypto || !crypto.subtle || !window.indexedDB) {
      show("This browser cannot open the app here: it needs service workers, " +
        "WebCrypto and IndexedDB (a private window may block them).", true);
      busy(true);
      return;
    }
    var params;
    var locking = new URLSearchParams(location.search).has("lock");
    busy(true);
    loadParams().then(function (p) {
      params = p;
      if (locking) {
        return forget().then(function () {
          history.replaceState(null, "", location.pathname);
          show("This device no longer remembers the password.");
          return null;
        });
      }
      return storedKey(params);
    }).then(function (rec) {
      if (rec) {
        show("Opening…");
        return registerWorker().then(openApp);
      }
      busy(false);
      input.focus();
    }).catch(function (e) {
      show("Could not load the gate: " + e.message, true);
    });

    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      if (!params || !input.value) return;
      busy(true);
      show("Checking…");
      var key;
      deriveKey(input.value, params).then(function (k) {
        key = k;
        return checkKey(key, params);
      }).then(function (ok) {
        if (!ok) {
          busy(false);
          input.value = "";
          input.focus();
          show("Wrong password.", true);
          return;
        }
        var rec = { key: key, build: params.build, persist: remember.checked,
          token: null, saved: Date.now(), lastUsed: Date.now() };
        if (!rec.persist) {
          rec.token = randomToken();
          setSessionCookie(rec.token);
        } else {
          clearSessionCookie();
        }
        return putRecord(rec).then(registerWorker).then(function () {
          show("Opening…");
          openApp();
        });
      }).catch(function (e) {
        busy(false);
        show("Something went wrong: " + e.message, true);
      });
    });
  }

  start();
})();
