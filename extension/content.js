/**
 * PassBox — Content Script
 *
 * Injected into all web pages. Responsibilities:
 *   1. Detect login forms (password + username fields)
 *   2. Capture form submissions and prompt user to save credentials
 *   3. Autofill credentials when requested by the popup/background
 *   4. Inject a PassBox icon into password fields for quick access
 */

(function () {
  'use strict';

  // Prevent double-injection
  if (window.__passboxInjected) return;
  window.__passboxInjected = true;

  // ── Form Detection ───────────────────────────────────────────────

  /**
   * Finds password fields and their associated username fields on the page.
   * Returns an array of { form, usernameField, passwordField } objects.
   */
  function detectLoginForms() {
    const passwordFields = document.querySelectorAll(
      'input[type="password"]:not([data-passbox-detected])'
    );
    const results = [];

    for (const pwField of passwordFields) {
      pwField.setAttribute('data-passbox-detected', 'true');

      const form = pwField.closest('form');
      const container = form || pwField.parentElement?.parentElement || document.body;

      // Find associated username/email field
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

  /**
   * Heuristically finds the username/email input associated with a password field.
   */
  function findUsernameField(container, passwordField) {
    // Priority 1: Look for autocomplete="username" or "email"
    const autoCompleteField = container.querySelector(
      'input[autocomplete="username"], input[autocomplete="email"]'
    );
    if (autoCompleteField) return autoCompleteField;

    // Priority 2: Look for input[type="email"]
    const emailField = container.querySelector('input[type="email"]');
    if (emailField) return emailField;

    // Priority 3: Look for text inputs near the password field
    const textInputs = container.querySelectorAll(
      'input[type="text"], input:not([type])'
    );

    // Find the text input closest to (and before) the password field in DOM order
    let closest = null;
    for (const input of textInputs) {
      // Skip hidden fields, submit buttons, etc.
      if (input.offsetParent === null) continue;
      if (input.type === 'hidden' || input.type === 'submit') continue;

      const pwRect = passwordField.getBoundingClientRect();
      const inputRect = input.getBoundingClientRect();

      // Prefer fields above the password field
      if (inputRect.top < pwRect.top || inputRect.left < pwRect.left) {
        closest = input;
      }
    }

    return closest;
  }

  // ── Form Submit Capture ────────────────────────────────────────────

  /**
   * Attaches a submit listener to capture credentials when a form is submitted.
   */
  function attachSubmitListener(formData) {
    const { form, container, usernameField, passwordField } = formData;

    const captureCredentials = () => {
      const username = usernameField?.value || '';
      const password = passwordField?.value || '';

      if (!password) return; // No password entered, nothing to save

      const domain = window.location.hostname;

      // Send captured credentials to background for save prompt
      chrome.runtime.sendMessage({
        type: 'SAVE_PROMPT',
        domain,
        username,
        password,
        url: window.location.href,
      }).catch(() => {});
    };

    if (form) {
      form.addEventListener('submit', captureCredentials, { capture: true });
    }

    // Also listen for Enter key on password field (forms without explicit submit)
    passwordField.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        captureCredentials();
      }
    });
  }

  // ── PassBox Icon Badge ─────────────────────────────────────────────

  /**
   * Injects a small PassBox icon into password fields for quick autofill access.
   */
  function injectFieldIcon(passwordField) {
    // Don't inject if already present
    if (passwordField.getAttribute('data-passbox-icon')) return;
    passwordField.setAttribute('data-passbox-icon', 'true');

    const icon = document.createElement('div');
    icon.className = 'passbox-field-icon';
    icon.innerHTML = `
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#667eea" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
        <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
        <circle cx="12" cy="16" r="1"></circle>
      </svg>
    `;
    icon.title = 'PassBox — Click to autofill';

    // Style the icon
    Object.assign(icon.style, {
      position: 'absolute',
      right: '8px',
      top: '50%',
      transform: 'translateY(-50%)',
      cursor: 'pointer',
      zIndex: '999999',
      width: '22px',
      height: '22px',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      borderRadius: '4px',
      backgroundColor: 'rgba(102, 126, 234, 0.1)',
      transition: 'background-color 0.2s',
    });

    icon.addEventListener('mouseenter', () => {
      icon.style.backgroundColor = 'rgba(102, 126, 234, 0.25)';
    });
    icon.addEventListener('mouseleave', () => {
      icon.style.backgroundColor = 'rgba(102, 126, 234, 0.1)';
    });

    // Click handler — request autofill from background
    icon.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();

      const domain = window.location.hostname;
      chrome.runtime.sendMessage({ type: 'AUTOFILL', domain }, (response) => {
        if (response?.credentials?.length > 0) {
          // Use the first matching credential
          const cred = response.credentials[0];
          fillCredentials(passwordField, cred);
        }
      });
    });

    // Position relative to the password field
    const wrapper = passwordField.parentElement;
    if (wrapper) {
      const computedStyle = getComputedStyle(wrapper);
      if (computedStyle.position === 'static') {
        wrapper.style.position = 'relative';
      }
      wrapper.appendChild(icon);
    }
  }

  // ── Autofill ───────────────────────────────────────────────────────

  /**
   * Fills credentials into form fields and dispatches events for framework
   * compatibility (React, Vue, Angular, etc.).
   */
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
  }

  /**
   * Sets a field's value and dispatches input/change events for framework compatibility.
   */
  function setFieldValue(field, value) {
    // Use the native setter to bypass React/Vue's synthetic event system
    const nativeInputValueSetter = Object.getOwnPropertyDescriptor(
      window.HTMLInputElement.prototype,
      'value'
    )?.set;

    if (nativeInputValueSetter) {
      nativeInputValueSetter.call(field, value);
    } else {
      field.value = value;
    }

    // Dispatch events that frameworks listen for
    field.dispatchEvent(new Event('input', { bubbles: true }));
    field.dispatchEvent(new Event('change', { bubbles: true }));
    field.dispatchEvent(new Event('blur', { bubbles: true }));
  }

  // ── Message listener (receive autofill commands from popup) ────────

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

  // ── MutationObserver for SPA form detection ────────────────────────

  function scanAndAttach() {
    const forms = detectLoginForms();
    for (const formData of forms) {
      attachSubmitListener(formData);
      injectFieldIcon(formData.passwordField);
    }
  }

  // Initial scan
  scanAndAttach();

  // Observe DOM changes for dynamically loaded forms
  const observer = new MutationObserver((mutations) => {
    let shouldScan = false;
    for (const mutation of mutations) {
      if (mutation.addedNodes.length > 0) {
        shouldScan = true;
        break;
      }
    }
    if (shouldScan) {
      // Debounce — wait for DOM to settle
      clearTimeout(window.__passboxScanTimeout);
      window.__passboxScanTimeout = setTimeout(scanAndAttach, 300);
    }
  });

  observer.observe(document.body, {
    childList: true,
    subtree: true,
  });
})();
