// nocache.js - injected into every frame before page scripts run.
//
// warbrowse measures what a page fetches on each visit, so nothing may be
// served from a cache the network never sees. The HTTP cache is disabled
// in the profile; this removes the two caches pages control themselves:
// service workers (which can answer requests without touching the
// network) and the Cache Storage API they use.
(function () {
  'use strict';
  try {
    if (typeof ServiceWorkerContainer !== 'undefined') {
      const reject = function () {
        return Promise.reject(new DOMException('Service workers are disabled in warbrowse', 'SecurityError'));
      };
      Object.defineProperty(ServiceWorkerContainer.prototype, 'register', {
        value: reject, writable: true, configurable: true
      });
    }
  } catch (e) { /* ignore */ }

  try {
    if (typeof CacheStorage !== 'undefined') {
      const P = CacheStorage.prototype;
      const define = function (name, fn) {
        Object.defineProperty(P, name, { value: fn, writable: true, configurable: true });
      };
      define('open', function () {
        return Promise.reject(new DOMException('Cache Storage is disabled in warbrowse', 'SecurityError'));
      });
      define('match', function () { return Promise.resolve(undefined); });
      define('has', function () { return Promise.resolve(false); });
      define('keys', function () { return Promise.resolve([]); });
      define('delete', function () { return Promise.resolve(false); });
    }
  } catch (e) { /* ignore */ }
})();
