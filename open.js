(() => {
  'use strict';
  const base = new URL('./', location.href);
  const form = document.querySelector('form');
  const input = form.querySelector('input');
  const button = form.querySelector('button');
  const status = form.querySelector('[role=status]');
  const decode = base64 => Uint8Array.from(atob(base64), c => c.charCodeAt(0));
  const encode = bytes => btoa(String.fromCharCode(...bytes));
  let storageName;
  let metadata;

  async function localFile(name) {
    const response = await fetch(new URL(name, base), { credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer' });
    if (!response.ok) throw new Error('read');
    return response;
  }
  async function unseal(bytes, key) {
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12), tagLength: 128 }, key, bytes.subarray(12));
  }
  async function readPayload() {
    status.textContent = 'Загружаем…';
    const response = await localFile('data.bin');
    const total = Number(response.headers.get('Content-Length'));
    if (!response.body || !Number.isSafeInteger(total) || total <= 0 || response.headers.get('Content-Encoding')) {
      return new Uint8Array(await response.arrayBuffer());
    }
    const reader = response.body.getReader();
    const payload = new Uint8Array(total);
    let offset = 0;
    let percent = -1;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      payload.set(value, offset);
      offset += value.length;
      const next = Math.floor(100 * offset / total);
      if (next !== percent) status.textContent = 'Загружаем… ' + next + '%';
      percent = next;
    }
    if (offset !== total) throw new Error('length');
    return payload;
  }
  async function show(rawKey) {
    const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
    const sealed = await readPayload();
    status.textContent = 'Проверяем содержимое…';
    const bytes = await unseal(sealed, key);
    const length = new DataView(bytes).getUint32(0);
    const meta = JSON.parse(new TextDecoder().decode(new Uint8Array(bytes, 4, length)));
    const code = URL.createObjectURL(new Blob([meta.viewer], { type: 'text/javascript' }));
    try {
      const viewer = await import(code);
      // Save only after the entire content has authenticated. Restricted storage
      // still permits viewing this document with the key in memory.
      try { sessionStorage.setItem(storageName, encode(rawKey)); } catch {}
      viewer.render(meta.entries, new Uint8Array(bytes, 4 + length));
    } finally {
      URL.revokeObjectURL(code);
      rawKey.fill(0);
    }
  }
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (!metadata || button.disabled) return;
    button.disabled = true;
    status.textContent = 'Открываем…';
    let rawKey;
    try {
      const bytes = new TextEncoder().encode(input.value);
      input.value = '';
      const secret = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
      bytes.fill(0);
      const wrappingKey = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256',
        iterations: metadata.iterations, salt: decode(metadata.salt) }, secret, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      rawKey = new Uint8Array(await unseal(decode(metadata.envelope), wrappingKey));
    } catch {
      status.textContent = 'Не удалось открыть. Проверьте пароль.';
      button.disabled = false;
      input.focus();
      return;
    }
    try { await show(rawKey); } catch {
      status.textContent = 'Не удалось загрузить или проверить содержимое.';
      button.disabled = false;
    }
  });
  async function start() {
    button.disabled = true;
    if (!globalThis.crypto?.subtle) throw new Error('crypto');
    const meta = await (await localFile('entry.json')).json();
    if (meta.version !== 1 || meta.iterations !== 600000 || decode(meta.salt).length !== 16 ||
        decode(meta.envelope).length !== 60) throw new Error('metadata');
    metadata = meta;
    storageName = 'access:' + base.pathname + ':' + meta.salt;
    let saved;
    try { saved = sessionStorage.getItem(storageName); } catch {}
    if (saved) {
      try { await show(decode(saved)); return; } catch {
        try { sessionStorage.removeItem(storageName); } catch {}
        status.textContent = 'Не удалось восстановить доступ.';
      }
    }
    button.disabled = false;
  }
  start().catch(() => { status.textContent = 'Не удалось подготовить вход. Обновите страницу.'; });
})();
