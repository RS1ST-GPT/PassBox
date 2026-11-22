/**
 * PassBox — Popup UI Logic
 *
 * Controls screen navigation, form submission, vault display,
 * password generation, and communication with the background worker.
 */

(function () {
  'use strict';

  // ── State ──────────────────────────────────────────────────────

  let currentScreen = 'auth';
  let isRegistering = false;
  let editingItemId = null;
  let vaultItems = [];
  let pendingCredential = null;
  let googlePendingCode = null;

  // ── DOM References ─────────────────────────────────────────────

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => document.querySelectorAll(sel);

  // Screens
  const screenAuth = $('#screen-auth');
  const screenVault = $('#screen-vault');
  const screenEdit = $('#screen-edit');
  const screenSettings = $('#screen-settings');

  // Header
  const btnSettings = $('#btn-settings');
  const btnLock = $('#btn-lock');

  // Auth
  const authForm = $('#auth-form');
  const authEmail = $('#auth-email');
  const authPassword = $('#auth-password');
  const authTitle = $('#auth-title');
  const authSubtitle = $('#auth-subtitle');
  const authBtnText = $('#auth-btn-text');
  const authSpinner = $('#auth-spinner');
  const authError = $('#auth-error');
  const authToggle = $('#auth-toggle');
  const togglePassword = $('#toggle-password');
  const googleSignIn = $('#google-signin');

  // Save prompt
  const savePrompt = $('#save-prompt');
  const savePromptDomain = $('#save-prompt-domain');
  const savePromptYes = $('#save-prompt-yes');
  const savePromptNo = $('#save-prompt-no');

  // Vault
  const vaultSearch = $('#vault-search');
  const vaultList = $('#vault-list');
  const vaultEmpty = $('#vault-empty');
  const btnAdd = $('#btn-add');

  // Edit
  const editForm = $('#edit-form');
  const editTitle = $('#edit-title');
  const editWebsite = $('#edit-website');
  const editUsername = $('#edit-username');
  const editPassword = $('#edit-password');
  const editNotes = $('#edit-notes');
  const editBtnText = $('#edit-btn-text');
  const editSpinner = $('#edit-spinner');
  const editError = $('#edit-error');
  const btnBack = $('#btn-back');
  const btnCopyPw = $('#btn-copy-pw');
  const btnGenerate = $('#btn-generate');

  // Generator
  const genLength = $('#gen-length');
  const genLengthValue = $('#gen-length-value');
  const genUppercase = $('#gen-uppercase');
  const genLowercase = $('#gen-lowercase');
  const genDigits = $('#gen-digits');
  const genSymbols = $('#gen-symbols');
  const strengthBar = $('#strength-bar');
  const strengthText = $('#strength-text');

  // Settings
  const btnSettingsBack = $('#btn-settings-back');
  const settingsEmail = $('#settings-email');
  const settingLockTimeout = $('#setting-lock-timeout');
  const btnLockNow = $('#btn-lock-now');
  const btnLogout = $('#btn-logout');

  // Toast
  const toast = $('#toast');
  const toastMessage = $('#toast-message');

  // ── Messaging helper ───────────────────────────────────────────

  function sendMessage(message) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage(message, (response) => {
        if (chrome.runtime.lastError) {
          reject(new Error(chrome.runtime.lastError.message));
        } else if (response?.error) {
          reject(new Error(response.error));
        } else {
          resolve(response);
        }
      });
    });
  }

  // ── Screen Navigation ──────────────────────────────────────────

  function showScreen(name) {
    currentScreen = name;
    const screens = { auth: screenAuth, vault: screenVault, edit: screenEdit, settings: screenSettings };

    Object.values(screens).forEach((s) => (s.style.display = 'none'));
    screens[name].style.display = '';

    // Show/hide header actions
    const isAuthed = name !== 'auth';
    btnSettings.style.display = isAuthed ? '' : 'none';
    btnLock.style.display = isAuthed ? '' : 'none';
  }

  // ── Toast ──────────────────────────────────────────────────────

  let toastTimeout;
  function showToast(message, duration = 2500) {
    toastMessage.textContent = message;
    toast.style.display = '';
    clearTimeout(toastTimeout);
    toastTimeout = setTimeout(() => {
      toast.style.display = 'none';
    }, duration);
  }

  // ── Error Display ──────────────────────────────────────────────

  function showError(el, message) {
    el.textContent = message;
    el.style.display = '';
    setTimeout(() => {
      el.style.display = 'none';
    }, 5000);
  }

  // ── Auth ───────────────────────────────────────────────────────

  authToggle.addEventListener('click', () => {
    isRegistering = !isRegistering;
    if (isRegistering) {
      authTitle.textContent = 'Create Account';
      authSubtitle.textContent = 'Choose a strong master password';
      authBtnText.textContent = 'Create Account';
      authToggle.innerHTML = 'Already have an account? <strong>Log in</strong>';
    } else {
      authTitle.textContent = 'Welcome Back';
      authSubtitle.textContent = 'Enter your master password to unlock';
      authBtnText.textContent = 'Unlock';
      authToggle.innerHTML = "Don't have an account? <strong>Sign up</strong>";
    }
    authError.style.display = 'none';
  });

  togglePassword.addEventListener('click', () => {
    const isHidden = authPassword.type === 'password';
    authPassword.type = isHidden ? 'text' : 'password';
  });

  googleSignIn.addEventListener('click', () => {
    googleSignIn.disabled = true;
    googleSignIn.textContent = 'Opening Google sign-in...';
    window.open('http://localhost:3000/api/auth/google/start', '_blank');
  });

  window.addEventListener('message', (event) => {
    if (event.origin !== 'http://localhost:3000') return;
    if (event.data?.type !== 'PASSBOX_GOOGLE_AUTH') return;

    googlePendingCode = event.data.code;
    authEmail.value = event.data.email || '';
    authPassword.focus();
    authSubtitle.textContent = 'Enter or create a master password';
    authBtnText.textContent = 'Continue with Google';
    googleSignIn.disabled = false;
    googleSignIn.textContent = 'Continue with Google';
    showToast('Google account verified');
  });

  authForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = authEmail.value.trim();
    const masterPassword = authPassword.value;

    if (!email || !masterPassword) return;

    authSpinner.style.display = '';
    authBtnText.style.display = 'none';
    authError.style.display = 'none';

    try {
      if (googlePendingCode) {
        const googleResult = await sendMessage({
          type: 'GOOGLE_LOGIN',
          code: googlePendingCode,
          masterPassword,
        });
        authEmail.value = googleResult.email || email;
        googlePendingCode = null;
      } else if (isRegistering) {
        await sendMessage({ type: 'REGISTER', email, masterPassword });
        showToast('Account created! Logging in...');
        // Auto-login after registration
        await sendMessage({ type: 'LOGIN', email, masterPassword });
      } else {
        await sendMessage({ type: 'LOGIN', email, masterPassword });
      }

      // Clear form
      authPassword.value = '';

      // Load vault
      await loadVault();
      showScreen('vault');
      showToast('Vault unlocked');
    } catch (err) {
      showError(authError, err.message);
    } finally {
      authSpinner.style.display = 'none';
      authBtnText.style.display = '';
    }
  });

  // ── Vault ──────────────────────────────────────────────────────

  async function loadVault() {
    try {
      const response = await sendMessage({ type: 'GET_VAULT' });
      vaultItems = response.items || [];
      renderVault();
    } catch (err) {
      showToast('Failed to load vault');
    }
  }

  function renderVault(filter = '') {
    vaultList.innerHTML = '';
    const filtered = filter
      ? vaultItems.filter(
          (item) =>
            (item.website || '').toLowerCase().includes(filter) ||
            (item.username || '').toLowerCase().includes(filter) ||
            (item.websiteDomain || '').toLowerCase().includes(filter)
        )
      : vaultItems;

    if (filtered.length === 0) {
      vaultEmpty.style.display = '';
      return;
    }

    vaultEmpty.style.display = 'none';

    for (const item of filtered) {
      const domain = item.websiteDomain || extractDomain(item.website) || 'Unknown';
      const initial = domain.charAt(0).toUpperCase();

      const el = document.createElement('div');
      el.className = 'vault-item';
      el.innerHTML = `
        <div class="vault-item-icon">
          <img
            src="https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=32"
            alt=""
            onerror="this.style.display='none'; this.nextElementSibling.style.display=''"
          >
          <span class="favicon-fallback" style="display:none;">${initial}</span>
        </div>
        <div class="vault-item-info">
          <div class="vault-item-domain">${escapeHtml(domain)}</div>
          <div class="vault-item-username">${escapeHtml(item.username || '—')}</div>
        </div>
        <div class="vault-item-actions">
          <button class="vault-action-btn copy-user" title="Copy username">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
          </button>
          <button class="vault-action-btn copy-pw" title="Copy password">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          </button>
          <button class="vault-action-btn delete" title="Delete">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>
          </button>
        </div>
      `;

      // Click to edit
      el.addEventListener('click', (e) => {
        if (e.target.closest('.vault-action-btn')) return;
        openEditScreen(item);
      });

      // Copy username
      el.querySelector('.copy-user').addEventListener('click', (e) => {
        e.stopPropagation();
        copyToClipboard(item.username || '');
        showToast('Username copied');
      });

      // Copy password
      el.querySelector('.copy-pw').addEventListener('click', (e) => {
        e.stopPropagation();
        copyToClipboard(item.password || '');
        showToast('Password copied');
      });

      // Delete
      el.querySelector('.delete').addEventListener('click', async (e) => {
        e.stopPropagation();
        if (confirm(`Delete credentials for ${domain}?`)) {
          try {
            await sendMessage({ type: 'DELETE_CREDENTIAL', id: item.id });
            showToast('Deleted');
            await loadVault();
          } catch (err) {
            showToast('Failed to delete');
          }
        }
      });

      vaultList.appendChild(el);
    }
  }

  vaultSearch.addEventListener('input', () => {
    renderVault(vaultSearch.value.toLowerCase());
  });

  // ── Add / Edit ─────────────────────────────────────────────────

  btnAdd.addEventListener('click', () => {
    openEditScreen(null);
  });

  function openEditScreen(item) {
    editingItemId = item?.id || null;
    editTitle.textContent = item ? 'Edit Credential' : 'Add Credential';
    editWebsite.value = item?.website || '';
    editUsername.value = item?.username || '';
    editPassword.value = item?.password || '';
    editNotes.value = item?.notes || '';
    editError.style.display = 'none';
    updateStrength(editPassword.value);
    showScreen('edit');
  }

  btnBack.addEventListener('click', () => {
    showScreen('vault');
  });

  editForm.addEventListener('submit', async (e) => {
    e.preventDefault();

    const data = {
      id: editingItemId,
      website: editWebsite.value.trim(),
      username: editUsername.value.trim(),
      password: editPassword.value,
      notes: editNotes.value.trim(),
    };

    if (!data.password) {
      showError(editError, 'Password is required.');
      return;
    }

    editSpinner.style.display = '';
    editBtnText.style.display = 'none';

    try {
      await sendMessage({ type: 'SAVE_CREDENTIAL', data });
      showToast(editingItemId ? 'Updated' : 'Saved');
      await loadVault();
      showScreen('vault');
    } catch (err) {
      showError(editError, err.message);
    } finally {
      editSpinner.style.display = 'none';
      editBtnText.style.display = '';
    }
  });

  btnCopyPw.addEventListener('click', () => {
    copyToClipboard(editPassword.value);
    showToast('Password copied');
  });

  // ── Password Generator ─────────────────────────────────────────

  genLength.addEventListener('input', () => {
    genLengthValue.textContent = genLength.value;
  });

  btnGenerate.addEventListener('click', async () => {
    try {
      const options = {
        length: parseInt(genLength.value, 10),
        uppercase: genUppercase.checked,
        lowercase: genLowercase.checked,
        digits: genDigits.checked,
        symbols: genSymbols.checked,
      };

      const response = await sendMessage({ type: 'GENERATE_PASSWORD', options });
      editPassword.value = response.password;
      updateStrength(response.password);
      showToast('Password generated');
    } catch (err) {
      showToast('Failed to generate');
    }
  });

  editPassword.addEventListener('input', () => {
    updateStrength(editPassword.value);
  });

  function updateStrength(password) {
    if (!password) {
      strengthBar.className = 'strength-bar';
      strengthBar.style.width = '0%';
      strengthText.textContent = '';
      return;
    }

    let score = 0;
    if (password.length >= 8) score++;
    if (password.length >= 14) score++;
    if (password.length >= 20) score++;
    if (/[A-Z]/.test(password)) score++;
    if (/[a-z]/.test(password)) score++;
    if (/[0-9]/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;

    let level, label;
    if (score <= 2) {
      level = 'weak'; label = 'Weak';
    } else if (score <= 4) {
      level = 'fair'; label = 'Fair';
    } else if (score <= 5) {
      level = 'good'; label = 'Good';
    } else {
      level = 'strong'; label = 'Strong';
    }

    strengthBar.className = `strength-bar ${level}`;
    strengthText.textContent = label;
  }

  // ── Settings ───────────────────────────────────────────────────

  btnSettings.addEventListener('click', async () => {
    try {
      const status = await sendMessage({ type: 'GET_STATUS' });
      settingsEmail.textContent = status.email || '—';
    } catch {
      settingsEmail.textContent = '—';
    }
    showScreen('settings');
  });

  btnSettingsBack.addEventListener('click', () => {
    showScreen('vault');
  });

  btnLock.addEventListener('click', async () => {
    await sendMessage({ type: 'LOCK' });
    showScreen('auth');
    showToast('Vault locked');
  });

  btnLockNow.addEventListener('click', async () => {
    await sendMessage({ type: 'LOCK' });
    showScreen('auth');
    showToast('Vault locked');
  });

  btnLogout.addEventListener('click', async () => {
    await sendMessage({ type: 'LOCK' });
    // Clear all local data
    await chrome.storage.local.clear();
    authEmail.value = '';
    showScreen('auth');
    showToast('Logged out');
  });

  // ── Save Prompt ────────────────────────────────────────────────

  async function checkPendingCredential() {
    const data = await chrome.storage.session.get('pendingCredential');
    if (data.pendingCredential) {
      pendingCredential = data.pendingCredential;
      savePromptDomain.textContent = pendingCredential.domain;
      savePrompt.style.display = '';
    }
  }

  savePromptYes.addEventListener('click', async () => {
    if (!pendingCredential) return;

    try {
      await sendMessage({
        type: 'SAVE_CREDENTIAL',
        data: {
          website: pendingCredential.url || `https://${pendingCredential.domain}`,
          username: pendingCredential.username,
          password: pendingCredential.password,
        },
      });
      showToast('Credential saved');
      await loadVault();
    } catch (err) {
      showToast('Failed to save');
    }

    // Clear the pending credential
    await chrome.storage.session.remove('pendingCredential');
    savePrompt.style.display = 'none';
    pendingCredential = null;

    // Clear badge on current tab
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab) chrome.action.setBadgeText({ text: '', tabId: tab.id });
  });

  savePromptNo.addEventListener('click', async () => {
    await chrome.storage.session.remove('pendingCredential');
    savePrompt.style.display = 'none';
    pendingCredential = null;

    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab) chrome.action.setBadgeText({ text: '', tabId: tab.id });
  });

  // ── Listen for vault lock events ───────────────────────────────

  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === 'VAULT_LOCKED') {
      showScreen('auth');
    }
  });

  // ── Utilities ──────────────────────────────────────────────────

  function extractDomain(url) {
    if (!url) return '';
    try {
      return new URL(url).hostname;
    } catch {
      return url;
    }
  }

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  async function copyToClipboard(text) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Fallback
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
  }

  // ── Initialization ─────────────────────────────────────────────

  async function init() {
    try {
      const status = await sendMessage({ type: 'GET_STATUS' });
      if (status.isAuthenticated) {
        await loadVault();
        showScreen('vault');
        await checkPendingCredential();
      } else {
        showScreen('auth');
      }
    } catch {
      showScreen('auth');
    }
  }

  init();
})();
