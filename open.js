// Runs in its own worker, created under the gate's same-origin network policy.
// The rendered document retains connect-src 'none'. The worker handles only ciphertext.
function rangeTransport() {
  let url, total, full;
  let forceReload = false;
  let fullOnly = false;
  const timeout = 12000;

  function useFull(state, start, length, progress) {
    return new Promise((resolve, reject) => {
      function check() {
        progress(Math.min(state.used, start + length), start + length);
        if (state.used >= start + length) {
          state.listeners.delete(check);
          resolve(state.bytes.slice(start, start + length));
        } else if (state.error) {
          state.listeners.delete(check);
          reject(state.error);
        }
      }
      state.listeners.add(check);
      check();
    });
  }

  async function pump(response, buffer, notify, arm) {
    const reader = response.body.getReader();
    let used = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (used + value.length > buffer.length) throw Error('length');
        buffer.set(value, used);
        used += value.length;
        arm();
        notify(used);
      }
      if (used !== buffer.length) throw Error('length');
    } finally { reader.releaseLock(); }
  }

  async function read(start, length, progress, attempt, entire) {
    if (full) return useFull(full, start, length, progress);
    const abort = new AbortController();
    let timer;
    const arm = () => {
      clearTimeout(timer);
      timer = setTimeout(() => abort.abort(), timeout);
    };
    const finish = () => { clearTimeout(timer); abort.abort(); };
    arm();
    let handedOff = false;
    try {
      const response = await fetch(url, {
        headers: entire ? {} : { Range: 'bytes=' + start + '-' + (start + length - 1) },
        credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer',
        cache: attempt || forceReload ? 'reload' : 'default', signal: abort.signal
      });
      if (response.status === 200) fullOnly = true;
      if (response.status === 200 && !entire && response.headers.get('Content-Encoding')) {
        // Retry without Range so content negotiation and decoded offsets agree.
        throw Error('encoded range');
      }
      if (response.status === 200) {
        if (!full) {
          const state = { bytes: new Uint8Array(total), used: 0, listeners: new Set(), cancel: () => abort.abort() };
          full = state;
          handedOff = true;
          // The browser decodes HTTP gzip. Authenticated ranges refer to decoded bytes.
          // Resolve each subscriber as soon as its own end offset has arrived.
          pump(response, state.bytes, used => {
            state.used = used;
            for (const check of state.listeners) check();
          }, arm).catch(error => {
            state.error = error;
            if (full === state) full = null;
            for (const check of state.listeners) check();
          }).finally(finish);
        }
        return useFull(full, start, length, progress);
      }
      if (response.status !== 206) throw Error('network');
      const expected = 'bytes ' + start + '-' + (start + length - 1) + '/' + total;
      if (response.headers.get('Content-Range') !== expected) throw Error('range');
      const result = new Uint8Array(length);
      await pump(response, result, used => progress(used, length), arm);
      return result;
    } finally {
      if (!handedOff) finish();
    }
  }

  self.onmessage = async ({ data }) => {
    if (data.init) {
      forceReload = Boolean(data.fresh);
      url = data.url;
      total = data.size;
      return;
    }
    if (data.reset) {
      forceReload = true;
      full?.cancel();
      full = null;
      return;
    }
    const { id, start, length } = data;
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(length) ||
        start < 0 || length < 28 || start + length > total) {
      self.postMessage({ id, failed: true });
      return;
    }
    let last = -1;
    function progress(used, goal) {
      const percent = Math.floor(100 * used / goal);
      if (percent !== last) self.postMessage({ id, percent });
      last = percent;
    }
    let entire = false;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const bytes = await read(start, length, progress, attempt, entire || fullOnly);
        self.postMessage({ id, bytes }, [bytes.buffer]);
        return;
      } catch (error) {
        // Some browsers reject a gzip-encoded 200 to an identity Range request
        // before exposing its headers. An ordinary GET can decode that representation.
        entire = error instanceof TypeError || error.message === 'encoded range' || error.message === 'range' || error.message === 'length';
        if (!attempt) self.postMessage({ id, retry: true });
      }
    }
    self.postMessage({ id, failed: true });
  };
}

(() => {
  'use strict';
  const base = new URL('./', location.href);
  const form = document.querySelector('form');
  const input = form.querySelector('input');
  const button = form.querySelector('button');
  const status = form.querySelector('[role=status]');
  const decode = base64 => Uint8Array.from(atob(base64), c => c.charCodeAt(0));
  const encode = bytes => btoa(String.fromCharCode(...bytes));
  let storageName, metadata;

  function channel(fresh) {
    const source = URL.createObjectURL(new Blob(['(' + rangeTransport.toString() + ')()'], { type: 'text/javascript' }));
    const worker = new Worker(source);
    const url = new URL('data.bin', base);
    url.searchParams.set('v', metadata.salt);
    worker.postMessage({ init: true, url: url.href, size: metadata.size, fresh });
    const pending = new Map();
    let sequence = 0;
    let closed = false;
    worker.onmessage = ({ data }) => {
      const request = pending.get(data.id);
      if (!request) return;
      if (data.bytes || data.failed) {
        pending.delete(data.id);
        if (data.bytes) request.resolve(data.bytes);
        else request.reject(Error('read'));
      } else request.progress?.(data);
    };
    function close() {
      closed = true;
      worker.terminate();
      URL.revokeObjectURL(source);
      for (const req of pending.values()) req.reject(Error('closed'));
      pending.clear();
    }
    worker.onerror = close;
    return {
      read(start, length, progress) {
        if (closed) return Promise.reject(Error('closed'));
        return new Promise((resolve, reject) => {
          const id = ++sequence;
          pending.set(id, { resolve, reject, progress });
          worker.postMessage({ id, start, length });
        });
      },
      invalidate() { worker.postMessage({ reset: true }); },
      close
    };
  }
  function unseal(bytes, key, label) {
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12), tagLength: 128,
      additionalData: new TextEncoder().encode(label) }, key, bytes.subarray(12));
  }
  async function unzip(bytes) {
    return new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
  }
  async function show(rawKey, fresh) {
    const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
    const transport = channel(fresh);
    async function readBlock(id, start, length, compressed, progress) {
      const encrypted = await transport.read(start, length, progress);
      let bytes;
      try { bytes = await unseal(encrypted, key, 'block:' + id); }
      catch (error) { transport.invalidate(); throw error; }
      return compressed ? unzip(bytes) : bytes;
    }
    let code;
    try {
      const data = await readBlock(0, 0, metadata.head, true, msg => {
        status.textContent = msg.retry ? 'Связь прервалась. Пробуем ещё раз…' : 'Открываем страницу… ' + msg.percent + '%';
      });
      const meta = JSON.parse(new TextDecoder().decode(data));
      code = URL.createObjectURL(new Blob([meta.viewer], { type: 'text/javascript' }));
      const viewer = await import(code);
      try { sessionStorage.setItem(storageName, encode(rawKey)); } catch {}
      viewer.render(meta, (block, progress) => readBlock(block.id, metadata.head + block.offset, block.size, block.compressed, progress));
    } catch (error) {
      transport.close();
      throw error;
    } finally {
      if (code) URL.revokeObjectURL(code);
      rawKey.fill(0);
    }
  }

  let retryKey;
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (!metadata || button.disabled) return;
    button.disabled = true;
    status.textContent = 'Открываем…';
    let rawKey = retryKey;
    if (!rawKey) {
      try {
        const bytes = new TextEncoder().encode(input.value);
        input.value = '';
        const secret = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
        bytes.fill(0);
        const wrap = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', iterations: metadata.iterations,
          salt: decode(metadata.salt) }, secret, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
        rawKey = new Uint8Array(await unseal(decode(metadata.envelope), wrap, 'key:2'));
      } catch {
        status.textContent = 'Не удалось открыть. Проверьте пароль.';
        button.disabled = false;
        input.focus();
        return;
      }
    }
    await tryShow(rawKey);
  });
  async function tryShow(keyBytes) {
    try { await show(keyBytes.slice(), keyBytes === retryKey); keyBytes.fill(0); retryKey = undefined; } catch {
      retryKey = keyBytes;
      input.required = false;
      input.disabled = true;
      button.textContent = 'Повторить загрузку';
      status.textContent = 'Не удалось загрузить или проверить содержимое.';
      button.disabled = false;
    }
  }
  async function start() {
    if (!globalThis.crypto?.subtle) throw Error('crypto');
    const response = await fetch(new URL('entry.json?v=2', base), { credentials: 'omit', redirect: 'error',
      cache: 'no-cache', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(12000) });
    if (!response.ok) throw Error('metadata');
    const meta = await response.json();
    if (meta.version !== 2 || meta.iterations !== 600000 || decode(meta.salt).length !== 16 ||
        decode(meta.envelope).length !== 60 || !Number.isSafeInteger(meta.head) || meta.head < 28 ||
        !Number.isSafeInteger(meta.size) || meta.head > meta.size || meta.size > 134217728) throw Error('metadata');
    metadata = meta;
    storageName = 'access:' + base.pathname + ':' + meta.salt;
    let saved;
    try { saved = sessionStorage.getItem(storageName); } catch {}
    if (saved) { await tryShow(decode(saved)); return; }
    button.disabled = false;
  }
  start().catch(() => { status.textContent = 'Не удалось подготовить вход. Обновите страницу.'; });
})();
