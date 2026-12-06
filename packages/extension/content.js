/**
 * PassBox — Content Script (In-Page Autofill & Credential Capture)
 *
 * Responsibilities:
 *   1. Detect login & registration forms across SPAs and static pages.
 *   2. Inject interactive PassBox icon into password inputs.
 *   3. Floating Account Selector for multi-account sites.
 *   4. In-Page "Save Password" toast banner upon form submission.
 *   5. Autofill dispatch compatible with React, Vue, Angular, and native HTML forms.
 */

(function () {
  'use strict';

  if (window.__passboxInjected) return;
  window.__passboxInjected = true;

  // ── Intercept Google OAuth Callback ──────────────────────────────
  if (window.location.pathname.includes('/api/auth/google/callback')) {
    const notifyAuth = () => {
      const payloadEl = document.getElementById('passbox-auth-payload');
      if (payloadEl) {
        const code = payloadEl.getAttribute('data-code');
        const email = payloadEl.getAttribute('data-email');
        if (code && email) {
          chrome.runtime.sendMessage({
            type: 'GOOGLE_AUTH_CALLBACK',
            code,
            email,
          }).catch(() => {});
        }
      }
    };

    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', notifyAuth);
    } else {
      notifyAuth();
    }
    document.addEventListener('PassBoxAuthReady', notifyAuth);
    return; // Don't scan callback page for login inputs
  }

  // ── Form Detection ───────────────────────────────────────────────

  function detectLoginForms() {
    const passwordFields = document.querySelectorAll(
      'input[type="password"]:not([data-passbox-detected])'
    );
    const results = [];

    for (const pwField of passwordFields) {
      pwField.setAttribute('data-passbox-detected', 'true');

      const form = pwField.closest('form');
      const container = form || pwField.parentElement?.parentElement || document.body;
      const usernameField = findUsernameField(container, pwField);

      results.push({
        form,
        container,
        usernameField,
        passwordField: pwField,
      });
    }

    return results;
  }

  function findUsernameField(container, passwordField) {
    // Priority 1: Autocomplete attribute
    const autoCompleteField = container.querySelector(
      'input[autocomplete="username"], input[autocomplete="email"]'
    );
    if (autoCompleteField) return autoCompleteField;

    // Priority 2: Email input
    const emailField = container.querySelector('input[type="email"]');
    if (emailField) return emailField;

    // Priority 3: Visible text input near/before password field
    const textInputs = container.querySelectorAll(
      'input[type="text"], input:not([type])'
    );

    let closest = null;
    for (const input of textInputs) {
      if (input.offsetParent === null) continue;
      if (input.type === 'hidden' || input.type === 'submit') continue;

      const pwRect = passwordField.getBoundingClientRect();
      const inputRect = input.getBoundingClientRect();

      if (inputRect.top <= pwRect.top || inputRect.left <= pwRect.left) {
        closest = input;
      }
    }

    return closest;
  }

  // ── Floating Account Selector Dropdown ─────────────────────────────

  let activeDropdown = null;

  function closeDropdown() {
    if (activeDropdown) {
      activeDropdown.remove();
      activeDropdown = null;
    }
  }

  document.addEventListener('click', (e) => {
    if (activeDropdown && !activeDropdown.contains(e.target)) {
      closeDropdown();
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeDropdown();
  });

  function showAccountDropdown(passwordField, credentials) {
    closeDropdown();

    const rect = passwordField.getBoundingClientRect();
    const dropdown = document.createElement('div');
    dropdown.className = 'passbox-accounts-dropdown';

    Object.assign(dropdown.style, {
      position: 'fixed',
      top: `${rect.bottom + 6}px`,
      left: `${rect.left}px`,
      width: `${Math.max(rect.width, 260)}px`,
      maxHeight: '220px',
      overflowY: 'auto',
      backgroundColor: '#1a1f36',
      color: '#ffffff',
      borderRadius: '8px',
      boxShadow: '0 10px 25px -5px rgba(0, 0, 0, 0.4), 0 8px 10px -6px rgba(0, 0, 0, 0.3)',
      border: '1px solid rgba(255, 255, 255, 0.1)',
      zIndex: '2147483647',
      fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
      fontSize: '13px',
      padding: '6px',
    });

    const header = document.createElement('div');
    header.style.padding = '6px 8px 8px 8px';
    header.style.fontSize = '11px';
    header.style.fontWeight = '600';
    header.style.color = '#a0aec0';
    header.style.textTransform = 'uppercase';
    header.style.letterSpacing = '0.5px';
    header.style.borderBottom = '1px solid rgba(255, 255, 255, 0.08)';
    header.textContent = `PassBox (${credentials.length} accounts)`;
    dropdown.appendChild(header);

    for (const cred of credentials) {
      const item = document.createElement('div');
      Object.assign(item.style, {
        padding: '8px 10px',
        margin: '4px 0',
        borderRadius: '6px',
        cursor: 'pointer',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        transition: 'background-color 0.15s ease',
      });

      item.innerHTML = `
        <div style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
          <div style="font-weight: 500; color: #f7fafc;">${escapeHtml(cred.username || 'No username')}</div>
          <div style="font-size: 11px; color: #718096;">••••••••••••</div>
        </div>
        ${cred.totp ? '<span style="background: rgba(102,126,234,0.25); color: #9bb1ff; font-size: 10px; padding: 2px 6px; border-radius: 4px; font-weight: 600;">2FA</span>' : ''}
      `;

      item.addEventListener('mouseenter', () => {
        item.style.backgroundColor = 'rgba(102, 126, 234, 0.2)';
      });
      item.addEventListener('mouseleave', () => {
        item.style.backgroundColor = 'transparent';
      });

      item.addEventListener('click', (e) => {
        e.stopPropagation();
        fillCredentials(passwordField, cred);
        closeDropdown();
      });

      dropdown.appendChild(item);
    }

    document.body.appendChild(dropdown);
    activeDropdown = dropdown;
  }

  // ── In-Page Field Icon ─────────────────────────────────────────────

  function injectFieldIcon(passwordField) {
    if (passwordField.getAttribute('data-passbox-icon')) return;
    passwordField.setAttribute('data-passbox-icon', 'true');

    const icon = document.createElement('div');
    icon.className = 'passbox-field-icon';
    icon.title = 'PassBox — Autofill credentials';
    icon.innerHTML = `
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#667eea" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
        <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
        <circle cx="12" cy="16" r="1"></circle>
      </svg>
    `;

    Object.assign(icon.style, {
      position: 'absolute',
      right: '8px',
      top: '50%',
      transform: 'translateY(-50%)',
      cursor: 'pointer',
      zIndex: '2147483640',
      width: '24px',
      height: '24px',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      borderRadius: '4px',
      backgroundColor: 'rgba(102, 126, 234, 0.1)',
      transition: 'background-color 0.2s',
      userSelect: 'none',
    });

    icon.addEventListener('mouseenter', () => {
      icon.style.backgroundColor = 'rgba(102, 126, 234, 0.25)';
    });
    icon.addEventListener('mouseleave', () => {
      icon.style.backgroundColor = 'rgba(102, 126, 234, 0.1)';
    });

    icon.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();

      const domain = window.location.hostname;
      chrome.runtime.sendMessage({ type: 'AUTOFILL', domain }, (response) => {
        if (!response?.credentials || response.credentials.length === 0) {
          // Visual feedback when no credentials found
          icon.style.backgroundColor = 'rgba(239, 68, 68, 0.2)';
          setTimeout(() => {
            icon.style.backgroundColor = 'rgba(102, 126, 234, 0.1)';
          }, 800);
          return;
        }

        if (response.credentials.length === 1) {
          fillCredentials(passwordField, response.credentials[0]);
        } else {
          showAccountDropdown(passwordField, response.credentials);
        }
      });
    });

    const wrapper = passwordField.parentElement;
    if (wrapper) {
      const computedStyle = getComputedStyle(wrapper);
      if (computedStyle.position === 'static') {
        wrapper.style.position = 'relative';
      }
      wrapper.appendChild(icon);
    }
  }

  // ── Autofill Logic ─────────────────────────────────────────────────

  function fillCredentials(passwordField, credential) {
    const form = passwordField.closest('form');
    const container = form || passwordField.parentElement?.parentElement || document.body;
    const usernameField = findUsernameField(container, passwordField);

    if (usernameField && credential.username) {
      setFieldValue(usernameField, credential.username);
    }

    if (credential.password) {
      setFieldValue(passwordField, credential.password);
    }

    // Visual confirmation effect
    passwordField.style.transition = 'box-shadow 0.3s ease';
    const oldShadow = passwordField.style.boxShadow;
    passwordField.style.boxShadow = '0 0 0 2px #667eea';
    setTimeout(() => {
      passwordField.style.boxShadow = oldShadow;
    }, 700);
  }

  function setFieldValue(field, value) {
    const nativeInputValueSetter = Object.getOwnPropertyDescriptor(
      window.HTMLInputElement.prototype,
      'value'
    )?.set;

    if (nativeInputValueSetter) {
      nativeInputValueSetter.call(field, value);
    } else {
      field.value = value;
    }

    field.dispatchEvent(new Event('input', { bubbles: true }));
    field.dispatchEvent(new Event('change', { bubbles: true }));
    field.dispatchEvent(new Event('blur', { bubbles: true }));
  }

  // ── In-Page "Save Credentials" Banner ──────────────────────────────

  function showInPageSaveBanner(domain, username, password) {
    const existing = document.getElementById('passbox-save-banner');
    if (existing) existing.remove();

    const banner = document.createElement('div');
    banner.id = 'passbox-save-banner';

    Object.assign(banner.style, {
      position: 'fixed',
      top: '16px',
      right: '16px',
      width: '320px',
      backgroundColor: '#fff8e7',
      color: '#000000',
      borderRadius: '0',
      padding: '16px',
      boxShadow: '6px 6px 0 #000',
      border: '2px solid #000',
      zIndex: '2147483647',
      fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
      fontSize: '13px',
      animation: 'passboxFadeIn 0.25s ease-out',
    });

    banner.innerHTML = `
      <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px;">
        <div style="display: flex; align-items: center; gap: 8px;">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#000" stroke-width="2.5">
            <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
            <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
          </svg>
          <strong style="font-size: 14px; font-weight: 900; text-transform: uppercase; color: #000;">PassBox</strong>
        </div>
        <button id="passbox-banner-close" style="background: none; border: none; color: #000; cursor: pointer; font-size: 16px; font-weight: 900; padding: 0;">✕</button>
      </div>
      <p style="margin: 0 0 12px 0; color: #000; font-size: 13px;">Save password for <strong style="color: #000;">${escapeHtml(domain)}</strong>?</p>
      <div style="font-size: 12px; color: #1f1f1f; margin-bottom: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
        Account: <span style="color: #000; font-weight: 700;">${escapeHtml(username || 'No username')}</span>
      </div>
      <div style="display: flex; gap: 8px;">
        <button id="passbox-banner-save" style="flex: 1; padding: 7px 12px; background: #ffd23f; color: #000; border: 2px solid #000; border-radius: 0; box-shadow: 3px 3px 0 #000; font-weight: 800; cursor: pointer; font-size: 12px; text-transform: uppercase;">Save</button>
        <button id="passbox-banner-dismiss" style="padding: 7px 12px; background: #fff; color: #000; border: 2px solid #000; border-radius: 0; box-shadow: 3px 3px 0 #000; font-weight: 700; cursor: pointer; font-size: 12px;">Dismiss</button>
      </div>
    `;

    document.body.appendChild(banner);

    const closeBtn = banner.querySelector('#passbox-banner-close');
    const dismissBtn = banner.querySelector('#passbox-banner-dismiss');
    const saveBtn = banner.querySelector('#passbox-banner-save');

    const removeBanner = () => {
      banner.style.opacity = '0';
      banner.style.transform = 'translateY(-10px)';
      banner.style.transition = 'all 0.2s ease';
      setTimeout(() => banner.remove(), 200);
    };

    closeBtn.addEventListener('click', removeBanner);
    dismissBtn.addEventListener('click', removeBanner);

    saveBtn.addEventListener('click', async () => {
      saveBtn.disabled = true;
      saveBtn.textContent = 'Saving...';

      chrome.runtime.sendMessage(
        {
          type: 'SAVE_CREDENTIAL',
          data: {
            website: window.location.href,
            username,
            password,
          },
        },
        (res) => {
          if (res?.success) {
            saveBtn.textContent = 'Saved!';
            saveBtn.style.background = '#10b981';
            setTimeout(removeBanner, 1000);
          } else {
            saveBtn.textContent = 'Failed';
            saveBtn.style.background = '#ef4444';
            setTimeout(removeBanner, 1500);
          }
        }
      );
    });

    // Auto-dismiss after 15 seconds
    setTimeout(() => {
      if (document.body.contains(banner)) removeBanner();
    }, 15000);
  }

  // ── Form Submit Capture ────────────────────────────────────────────

  function attachSubmitListener(formData) {
    const { form, passwordField, usernameField } = formData;

    const captureCredentials = () => {
      const username = usernameField?.value || '';
      const password = passwordField?.value || '';

      if (!password) return;

      const domain = window.location.hostname;

      // 1. Notify background for toolbar badge / session storage
      chrome.runtime.sendMessage({
        type: 'SAVE_PROMPT',
        domain,
        username,
        password,
        url: window.location.href,
      }).catch(() => {});

      // 2. Render sleek in-page save notification banner
      showInPageSaveBanner(domain, username, password);
    };

    if (form) {
      form.addEventListener('submit', captureCredentials, { capture: true });
    }

    passwordField.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        captureCredentials();
      }
    });
  }

  // ── Message Listener ───────────────────────────────────────────────

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === 'FILL_CREDENTIALS') {
      const passwordFields = document.querySelectorAll('input[type="password"]');
      if (passwordFields.length > 0) {
        fillCredentials(passwordFields[0], message.credential);
        sendResponse({ success: true });
      } else {
        sendResponse({ error: 'No password field found on page.' });
      }
    }
    return false;
  });

  // ── MutationObserver for Dynamic SPAs ──────────────────────────────

  function scanAndAttach() {
    const forms = detectLoginForms();
    for (const formData of forms) {
      attachSubmitListener(formData);
      injectFieldIcon(formData.passwordField);
    }
  }

  scanAndAttach();

  const observer = new MutationObserver((mutations) => {
    let shouldScan = false;
    for (const mutation of mutations) {
      if (mutation.addedNodes.length > 0) {
        shouldScan = true;
        break;
      }
    }
    if (shouldScan) {
      clearTimeout(window.__passboxScanTimeout);
      window.__passboxScanTimeout = setTimeout(scanAndAttach, 300);
    }
  });

  observer.observe(document.body, {
    childList: true,
    subtree: true,
  });

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }
})();
