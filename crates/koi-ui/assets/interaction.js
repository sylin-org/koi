// Shared interaction semantics. The browser and desktop each provide one
// bounded `KoiOperator.perform(action, payload)` adapter.
(() => {
  const root = document;

  function statusNode(control) {
    return control.closest('main')?.querySelector('.operation-status');
  }

  function payload(form) {
    const result = Object.fromEntries(new FormData(form).entries());
    for (const key of ['ttl', 'ttl_mins']) {
      if (result[key] === '') delete result[key];
      else if (key in result) result[key] = Number(result[key]);
    }
    if ('enabled' in result) result.enabled = result.enabled === 'true';
    return result;
  }

  async function perform(control, action, values = {}) {
    const bridge = window.KoiOperator;
    const output = statusNode(control);
    if (!bridge?.perform) {
      if (output) output.textContent = 'This action is unavailable from the current connection.';
      return;
    }
    const button = control.matches('button') ? control : control.querySelector('button[type="submit"]');
    if (button?.disabled) return;
    if (control.dataset.confirm && !window.confirm(control.dataset.confirm)) return;
    const required = control.dataset.requireValue;
    if (required && values.confirmation !== required) {
      if (output) output.textContent = `Type ${required} exactly to continue.`;
      return;
    }
    if (button) button.disabled = true;
    if (output) {
      output.removeAttribute('data-error');
      output.textContent = 'Applying change…';
    }
    try {
      const result = await bridge.perform(action, values);
      if (output) output.textContent = result?.message || 'Change applied.';
      await bridge.refresh?.();
    } catch (error) {
      if (output) {
        output.dataset.error = 'true';
        output.textContent = typeof error === 'string' ? error : error?.message || 'The change could not be applied.';
      }
    } finally {
      if (button?.isConnected) button.disabled = false;
    }
  }

  root.addEventListener('click', event => {
    const favorite = event.target.closest('button[data-ui-favorite]');
    if (favorite && window.KoiOperator?.kind === 'native') {
      event.preventDefault();
      perform(favorite, 'ui_set_favorite', {
        service_id: favorite.dataset.serviceId,
        favorite: favorite.dataset.uiFavorite === 'true',
      });
      return;
    }
    const button = event.target.closest('button[data-operator-action]');
    if (!button) return;
    event.preventDefault();
    perform(button, button.dataset.operatorAction);
  });

  root.addEventListener('click', async event => {
    const button = event.target.closest('button[data-ui-endpoint]');
    if (!button || button.disabled) return;
    event.preventDefault();
    const { uiEndpoint: action, serviceId, endpointId, generation } = button.dataset;
    const selection = { action, service_id: serviceId, endpoint_id: endpointId, generation };
    const output = button.closest('dialog')?.querySelector('.endpoint-feedback')
      || document.getElementById('operator-status')
      || button.closest('main')?.querySelector('.endpoint-feedback');
    button.disabled = true;
    let changed = false;
    try {
      const address = await window.KoiOperator.perform('ui_endpoint', { selection });
      if (action === 'copy') {
        if (!address) throw new Error('No address was returned.');
        try { await navigator.clipboard.writeText(address); }
        catch { throw new Error('Could not copy the address. Select it and copy it manually.'); }
        button.textContent = 'Copied';
      }
      if (output) {
        delete output.dataset.error;
        output.textContent = action === 'copy' ? 'Address copied.' : 'Opened in your browser.';
      }
    } catch (error) {
      const message = typeof error === 'string' ? error : error?.message;
      changed = message === 'endpoint_changed';
      if (changed) {
        for (const sibling of button.closest('main')?.querySelectorAll('button[data-ui-endpoint]') || []) {
          if (sibling.dataset.generation === generation) sibling.disabled = true;
        }
      }
      if (output) {
        output.dataset.error = 'true';
        output.textContent = changed ? 'This address changed. Refresh and choose a current address.'
          : message || 'Cannot verify this address. Refresh and try again.';
      }
    } finally {
      if (button.isConnected && !changed && !button.closest('[data-stale]')) button.disabled = false;
    }
  });

  root.addEventListener('submit', event => {
    const alias = event.target.closest('form[data-ui-alias-form]');
    if (alias && window.KoiOperator?.kind === 'native') {
      event.preventDefault();
      perform(alias, 'ui_set_alias', {
        service_id: alias.dataset.serviceId,
        friendly_alias: alias.querySelector('[data-ui-alias]')?.value.trim() || null,
      });
      return;
    }
    const form = event.target.closest('form[data-operator-action]');
    if (!form) return;
    event.preventDefault();
    perform(form, form.dataset.operatorAction, payload(form));
  });
})();
