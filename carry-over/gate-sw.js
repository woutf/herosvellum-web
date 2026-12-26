// Service worker of the Hero's Vellum password gate (deploy/web-gate).
//
// Serves ./app/ from the encrypted files in ./enc/: maps the path to its
// encrypted file through the (encrypted) manifest, decrypts it with the key
// the gate page stored in IndexedDB, and answers with the right Content-Type.
// Without a usable key, page loads under ./app/ go back to the gate.
"use strict";

var DB_NAME = "hv-gate";
var STORE = "keys";
var RECORD = "key";
var COOKIE = "hv_gate_session";
var MANIFEST_AAD = "hv-gate:manifest";
// Without the Cookie Store API a session-only key is forgotten after this
// long without use (the browser-close check needs that API).
var SESSION_FALLBACK_MS = 12 * 60 * 60 * 1000;
var CACHE_BUDGET = 96 * 1024 * 1024; // decrypted files kept in memory

var SCOPE = self.registration.scope; // ends with "/"
var APP = SCOPE + "app/";
var APP_PATH = new URL(APP).pathname;

var state = null; // Promise of { key, manifest, rec } or null
var cache = new Map(); // relative path -> { body, type }
var cacheBytes = 0;

self.addEventListener("install", function () { self.skipWaiting(); });
self.addEventListener("activate", function (ev) { ev.waitUntil(self.clients.claim()); });

self.addEventListener("message", function (ev) {
  if (ev.data && ev.data.type === "key-changed") reset();
});

function reset() {
  state = null;
  cache.clear();
  cacheBytes = 0;
}

// ---- IndexedDB ------------------------------------------------------------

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

function forgetKey() {
  reset();
  return dbOp("readwrite", function (s) { return s.delete(RECORD); }).catch(function () {});
}

// ---- Key and manifest -----------------------------------------------------

function sessionStillOpen(rec) {
  if (rec.persist) return Promise.resolve(true);
  if (self.cookieStore && self.cookieStore.get) {
    return self.cookieStore.get(COOKIE).then(function (c) {
      return !!c && c.value === rec.token;
    }, function () { return false; });
  }
  return Promise.resolve(Date.now() - (rec.lastUsed || 0) < SESSION_FALLBACK_MS);
}

function decrypt(key, blob, aad) {
  var bytes = new Uint8Array(blob);
  return crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytes.subarray(0, 12),
      additionalData: new TextEncoder().encode(aad) },
    key, bytes.subarray(12));
}

function fetchManifest(key) {
  return fetch(SCOPE + "enc/manifest.bin", { cache: "no-cache" }).then(function (r) {
    if (!r.ok) throw new Error("manifest: HTTP " + r.status);
    return r.arrayBuffer();
  }).then(function (blob) {
    return decrypt(key, blob, MANIFEST_AAD);
  }).then(function (plain) {
    return JSON.parse(new TextDecoder().decode(plain));
  });
}

function loadState() {
  return dbOp("readonly", function (s) { return s.get(RECORD); }).then(function (rec) {
    if (!rec || !rec.key) return null;
    return sessionStillOpen(rec).then(function (open) {
      if (!open) return forgetKey().then(function () { return null; });
      return fetchManifest(rec.key).then(function (manifest) {
        return { key: rec.key, manifest: manifest, rec: rec };
      }, function (err) {
        // A key that no longer opens the manifest belongs to an older build
        // (new password or salt): forget it. Network errors keep it.
        if (err && err.name === "OperationError") {
          return forgetKey().then(function () { return null; });
        }
        throw err;
      });
    });
  });
}

function getState(refresh) {
  if (!state || refresh) {
    var old = state;
    state = loadState().then(function (s) {
      if (old) {
        // A new manifest (new deploy) makes cached files stale.
        return old.then(function (o) {
          if (!s || !o || o.manifest.build !== s.manifest.build) {
            cache.clear();
            cacheBytes = 0;
          }
          return s;
        }, function () { return s; });
      }
      return s;
    });
    state.then(function (s) { if (!s) state = null; }, function () { state = null; });
  }
  return state;
}

function touch(rec) {
  if (rec.persist || Date.now() - (rec.lastUsed || 0) < 5 * 60 * 1000) return;
  rec.lastUsed = Date.now();
  dbOp("readwrite", function (s) { return s.put(rec, RECORD); }).catch(function () {});
}

// ---- Requests -------------------------------------------------------------

self.addEventListener("fetch", function (ev) {
  var req = ev.request;
  if (req.method !== "GET" && req.method !== "HEAD") return;
  var url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.indexOf(APP_PATH) !== 0 && url.pathname + "/" !== APP_PATH) return;
  ev.respondWith(serve(req, url));
});

function isNavigation(req) {
  return req.mode === "navigate" || req.destination === "document" ||
    req.destination === "iframe";
}

function toGate(url) {
  return Response.redirect(SCOPE + "?next=" + encodeURIComponent(url.pathname + url.hash), 302);
}

function relativePath(url) {
  if (url.pathname + "/" === APP_PATH) return "index.html";
  var rel;
  try {
    rel = decodeURIComponent(url.pathname.slice(APP_PATH.length));
  } catch (e) {
    return null;
  }
  if (rel === "" || rel.slice(-1) === "/") rel += "index.html";
  return rel;
}

function ownFile(files, rel) {
  return rel !== null && Object.prototype.hasOwnProperty.call(files, rel)
    ? files[rel]
    : null;
}

function respond(entry, req) {
  var headers = { "Content-Type": entry.type, "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff" };
  return new Response(req.method === "HEAD" ? null : entry.body,
    { status: 200, headers: headers });
}

function plain(status, text) {
  return new Response(text, { status: status,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" } });
}

function serve(req, url) {
  var nav = isNavigation(req);
  if (url.pathname + "/" === APP_PATH) return Promise.resolve(Response.redirect(APP, 301));
  // Every page load re-reads the manifest, so a new deploy is picked up.
  return getState(nav).then(function (s) {
    if (!s) return nav ? toGate(url) : plain(401, "Locked");
    touch(s.rec);
    var rel = relativePath(url);
    if (rel === null) return plain(400, "Bad request");
    var files = s.manifest.files;
    var item = ownFile(files, rel);
    if (!item && nav) {
      rel = "index.html";
      item = ownFile(files, rel);
    }
    if (!item) return plain(404, "Not found");
    var hit = cache.get(rel);
    if (hit && hit.build === s.manifest.build) return respond(hit, req);
    return fetch(SCOPE + "enc/" + item.e).then(function (r) {
      if (!r.ok) {
        if (r.status === 404) reset(); // probably a newer deploy; re-read next time
        throw new Error("HTTP " + r.status);
      }
      return r.arrayBuffer();
    }).then(function (blob) {
      return decrypt(s.key, blob, item.e);
    }).then(function (body) {
      var entry = { body: body, type: item.t, build: s.manifest.build };
      if (body.byteLength <= CACHE_BUDGET / 4) {
        if (cacheBytes + body.byteLength > CACHE_BUDGET) {
          cache.clear();
          cacheBytes = 0;
        }
        cache.set(rel, entry);
        cacheBytes += body.byteLength;
      }
      return respond(entry, req);
    });
  }).catch(function (err) {
    return nav ? plain(503, "Could not open the app: " + err.message + "\nReload to try again.")
      : plain(503, "Unavailable");
  });
}
