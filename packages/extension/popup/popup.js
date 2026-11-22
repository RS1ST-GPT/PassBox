/**
 * PassBox — Popup UI Logic
 *
 * Full-featured controller for:
 *   - Screen navigation (Auth, Vault, Add/Edit, Generator, Settings)
 *   - Live TOTP generation & display
 *   - Item type switching (Logins, Cards, Notes) & category filtering
 *   - Password & passphrase generation with ambiguity filtering
 *   - Configurable auto-lock & secure clipboard auto-clear
 *   - Vault import and export
 */

(function () {
  'use strict';

  // ── State ──────────────────────────────────────────────────────
  let currentScreen = 'auth';
  let isRegistering = false;
  let editingItemId = null;
  let vaultItems = [];
  let currentCategory = 'all';
  let pendingCredential = null;
  let googlePendingCode = null;
  let totpInterval = null;
  let clipboardClearTimer = null;

  // ── DOM References ─────────────────────────────────────────────
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => document.querySelectorAll(sel);

  // Screens
  const screenAuth = $('#screen-auth');
  const screenVault = $('#screen-vault');
  const screenEdit = $('#screen-edit');
  const screenGenerator = $('#screen-generator');
  const screenSettings = $('#screen-settings');
  const screenImport = $('#screen-import');

  // Header Actions
  const btnOpenTab = $('#btn-open-tab');
  const btnGeneratorNav = $('#btn-generator-nav');
  const btnSettings = $('#btn-settings');
  const btnLock = $('#btn-lock');

  // Auth Elements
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

  // Save Prompt
  const savePrompt = $('#save-prompt');
  const savePromptDomain = $('#save-prompt-domain');
  const savePromptYes = $('#save-prompt-yes');
  const savePromptNo = $('#save-prompt-no');

  // Vault Elements
  const vaultSearch = $('#vault-search');
  const vaultList = $('#vault-list');
  const vaultEmpty = $('#vault-empty');
  const btnAdd = $('#btn-add');
  const catTabs = $$('.cat-tab');

  // Add/Edit Elements
  const editForm = $('#edit-form');
  const editTitle = $('#edit-title');
  const editType = $('#edit-type');
  const editWebsite = $('#edit-website');
  const editUsername = $('#edit-username');
  const editPassword = $('#edit-password');
  const toggleEditPassword = $('#toggle-edit-password');
  const editTotp = $('#edit-totp');
  const editNotes = $('#edit-notes');
  const editBtnText = $('#edit-btn-text');
  const editSpinner = $('#edit-spinner');
  const editError = $('#edit-error');
  const btnBack = $('#btn-back');
  const btnCopyPw = $('#btn-copy-pw');
  const strengthBar = $('#strength-bar');
  const strengthText = $('#strength-text');

  // Card Fields
  const groupCardFields = $('#group-card-fields');
  const editCardholder = $('#edit-cardholder');
  const editCardnumber = $('#edit-cardnumber');
  const editCardexpiry = $('#edit-cardexpiry');
  const editCardcvv = $('#edit-cardcvv');

  // Field Groups for conditional visibility
  const groupWebsite = $('#group-website');
  const groupUsername = $('#group-username');
  const groupPassword = $('#group-password');
  const groupTotp = $('#group-totp');

  // Standalone Generator Elements
  const btnGenBack = $('#btn-gen-back');
  const genOutput = $('#gen-output');
  const btnCopyGenerated = $('#btn-copy-generated');
  const btnRegenerate = $('#btn-regenerate');
  const genModePassword = $('#gen-mode-password');
  const genModePassphrase = $('#gen-mode-passphrase');
  const panelPwControls = $('#panel-pw-controls');
  const panelPhraseControls = $('#panel-phrase-controls');
  const genLength = $('#gen-length');
  const genLengthValue = $('#gen-length-value');
  const genWords = $('#gen-words');
  const genWordsValue = $('#gen-words-value');
  const genSeparator = $('#gen-separator');
  const genUppercase = $('#gen-uppercase');
  const genLowercase = $('#gen-lowercase');
  const genDigits = $('#gen-digits');
  const genSymbols = $('#gen-symbols');
  const genAvoidAmbiguous = $('#gen-avoid-ambiguous');

  // Settings Elements
  const btnSettingsBack = $('#btn-settings-back');
  const settingsEmail = $('#settings-email');
  const settingLockTimeout = $('#setting-lock-timeout');
  const settingServerUrl = $('#setting-server-url');
  const btnImportGoogle = $('#btn-import-google');
  const fileImportGoogle = $('#file-import-google');
  const btnEmptyImportGoogle = $('#btn-empty-import-google');
  const btnExportVault = $('#btn-export-vault');
  const btnImportVault = $('#btn-import-vault');
  const fileImport = $('#file-import');
  const btnEmptyTrash = $('#btn-empty-trash');
  const btnLockNow = $('#btn-lock-now');
  const btnLogout = $('#btn-logout');

  // Import Screen Elements
  const btnImportBack = $('#btn-import-back');
  const btnImportSelectFile = $('#btn-import-select-file');

  // Toast
  const toast = $('#toast');
  const toastMessage = $('#toast-message');

  // ── Messaging Helper ───────────────────────────────────────────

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
    const screens = {
      auth: screenAuth,
      vault: screenVault,
      edit: screenEdit,
      generator: screenGenerator,
      settings: screenSettings,
      import: screenImport,
    };

    Object.values(screens).forEach((s) => (s.style.display = 'none'));
    if (screens[name]) screens[name].style.display = '';

    const isAuthed = name !== 'auth';
    btnGeneratorNav.style.display = isAuthed ? '' : 'none';
    btnSettings.style.display = isAuthed ? '' : 'none';
    btnLock.style.display = isAuthed ? '' : 'none';

    if (name === 'vault') {
      startTotpTicker();
    } else {
      stopTotpTicker();
    }
  }

  // ── Toast Notifications ────────────────────────────────────────

  let toastTimeout;
  function showToast(message, duration = 2800) {
    toastMessage.textContent = message;
    toast.style.display = '';
    clearTimeout(toastTimeout);
    toastTimeout = setTimeout(() => {
      toast.style.display = 'none';
    }, duration);
  }

  function showError(el, message) {
    el.textContent = message;
    el.style.display = '';
    setTimeout(() => {
      el.style.display = 'none';
    }, 5000);
  }

  // ── Clipboard with Auto-Clear Protection ────────────────────────

  async function copyWithAutoClear(text, label = 'Copied') {
    if (!text) return;

    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }

    showToast(`${label} (clipboard clears in 30s)`);

    clearTimeout(clipboardClearTimer);
    clipboardClearTimer = setTimeout(async () => {
      try {
        const currentClip = await navigator.clipboard.readText();
        if (currentClip === text) {
          await navigator.clipboard.writeText('');
        }
      } catch {
        // clipboard read may be restricted
      }
    }, 30000);
  }

  // ── Auth Handling ──────────────────────────────────────────────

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
    authPassword.type = authPassword.type === 'password' ? 'text' : 'password';
  });

  function applyGoogleAuth(code, email) {
    googlePendingCode = code;
    authEmail.value = email || '';
    authPassword.focus();
    authSubtitle.textContent = 'Enter or create your master password';
    authBtnText.textContent = 'Continue with Google';
    googleSignIn.disabled = false;
    googleSignIn.textContent = 'Google Account Connected ✓';
    showToast(`Google account verified (${email})`);
  }

  googleSignIn.addEventListener('click', async () => {
    googleSignIn.disabled = true;
    googleSignIn.textContent = 'Opening Google sign-in...';
    try {
      const status = await sendMessage({ type: 'GET_STATUS' });
      const serverUrl = status.serverUrl || 'http://localhost:3000';
      chrome.tabs.create({ url: `${serverUrl}/api/auth/google/start` });
    } catch {
      window.open('http://localhost:3000/api/auth/google/start', '_blank');
    }
  });

  window.addEventListener('message', (event) => {
    if (event.data?.type !== 'PASSBOX_GOOGLE_AUTH') return;
    applyGoogleAuth(event.data.code, event.data.email);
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
        await chrome.storage.session.remove('pendingGoogleAuth');
      } else if (isRegistering) {
        await sendMessage({ type: 'REGISTER', email, masterPassword });
        showToast('Account created! Logging in...');
        await sendMessage({ type: 'LOGIN', email, masterPassword });
      } else {
        await sendMessage({ type: 'LOGIN', email, masterPassword });
      }

      authPassword.value = '';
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

  // ── Vault Rendering & Filtering ────────────────────────────────

  async function loadVault() {
    try {
      const response = await sendMessage({ type: 'GET_VAULT' });
      vaultItems = response.items || [];
      renderVault();
    } catch (err) {
      showToast('Failed to load vault');
    }
  }

  catTabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      catTabs.forEach((t) => t.classList.remove('active'));
      tab.classList.add('active');
      currentCategory = tab.dataset.type;
      renderVault(vaultSearch.value.toLowerCase());
    });
  });

  vaultSearch.addEventListener('input', () => {
    renderVault(vaultSearch.value.toLowerCase());
  });

  function renderVault(filter = '') {
    vaultList.innerHTML = '';

    const filtered = vaultItems.filter((item) => {
      // Category filter
      if (currentCategory !== 'all' && (item.itemType || 'login') !== currentCategory) {
        return false;
      }
      // Search filter
      if (!filter) return true;
      return (
        (item.website || '').toLowerCase().includes(filter) ||
        (item.username || '').toLowerCase().includes(filter) ||
        (item.websiteDomain || '').toLowerCase().includes(filter) ||
        (item.notes || '').toLowerCase().includes(filter)
      );
    });

    if (filtered.length === 0) {
      vaultEmpty.style.display = '';
      return;
    }

    vaultEmpty.style.display = 'none';

    for (const item of filtered) {
      const type = item.itemType || 'login';
      const domain = item.websiteDomain || extractDomain(item.website) || (type === 'card' ? 'Payment Card' : 'Secure Note');
      const initial = domain.charAt(0).toUpperCase();

      const el = document.createElement('div');
      el.className = 'vault-item';

      let iconHtml = '';
      if (type === 'card') {
        iconHtml = `
          <div class="vault-item-icon" style="background: rgba(236,72,153,0.15); color: #f472b6;">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="1" y="4" width="22" height="16" rx="2" ry="2"/><line x1="1" y1="10" x2="23" y2="10"/></svg>
          </div>
        `;
      } else if (type === 'note') {
        iconHtml = `
          <div class="vault-item-icon" style="background: rgba(16,185,129,0.15); color: #34d399;">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
          </div>
        `;
      } else {
        iconHtml = `
          <div class="vault-item-icon">
            <img
              src="https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=32"
              alt=""
              onerror="this.style.display='none'; this.nextElementSibling.style.display=''"
            >
            <span class="favicon-fallback" style="display:none;">${initial}</span>
          </div>
        `;
      }

      el.innerHTML = `
        ${iconHtml}
        <div class="vault-item-info">
          <div class="vault-item-domain">${escapeHtml(domain)}</div>
          <div class="vault-item-username">${escapeHtml(item.username || (type === 'card' ? item.cardholderName || 'Card' : 'Note'))}</div>
          ${item.totpCode ? `
            <div class="totp-badge" title="Click to copy 2FA code" data-totp="${item.totpCode}">
              <span class="totp-code">${item.totpCode}</span>
              <span class="totp-timer">${item.totpRemaining || 30}s</span>
            </div>
          ` : ''}
        </div>
        <div class="vault-item-actions">
          ${item.username ? `
            <button class="vault-action-btn copy-user" title="Copy username">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
            </button>
          ` : ''}
          ${item.password ? `
            <button class="vault-action-btn copy-pw" title="Copy password">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            </button>
          ` : ''}
          <button class="vault-action-btn delete" title="Move to trash">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>
          </button>
        </div>
      `;

      el.addEventListener('click', (e) => {
        if (e.target.closest('.vault-action-btn') || e.target.closest('.totp-badge')) return;
        openEditScreen(item);
      });

      const totpBadge = el.querySelector('.totp-badge');
      if (totpBadge) {
        totpBadge.addEventListener('click', (e) => {
          e.stopPropagation();
          copyWithAutoClear(item.totpCode, '2FA Code copied');
        });
      }

      const copyUserBtn = el.querySelector('.copy-user');
      if (copyUserBtn) {
        copyUserBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          copyWithAutoClear(item.username, 'Username copied');
        });
      }

      const copyPwBtn = el.querySelector('.copy-pw');
      if (copyPwBtn) {
        copyPwBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          copyWithAutoClear(item.password, 'Password copied');
        });
      }

      el.querySelector('.delete').addEventListener('click', async (e) => {
        e.stopPropagation();
        if (confirm(`Move ${domain} to trash?`)) {
          try {
            await sendMessage({ type: 'DELETE_CREDENTIAL', id: item.id });
            showToast('Moved to trash');
            await loadVault();
          } catch (err) {
            showToast('Failed to delete');
          }
        }
      });

      vaultList.appendChild(el);
    }
  }

  // ── TOTP Real-Time Ticker ──────────────────────────────────────

  function startTotpTicker() {
    stopTotpTicker();
    totpInterval = setInterval(async () => {
      let needsRerender = false;
      for (const item of vaultItems) {
        if (item.totpSecret) {
          try {
            const res = await sendMessage({ type: 'GET_TOTP', secret: item.totpSecret });
            if (res.totp !== item.totpCode || res.remaining !== item.totpRemaining) {
              item.totpCode = res.totp;
              item.totpRemaining = res.remaining;
              needsRerender = true;
            }
          } catch {}
        }
      }
      if (needsRerender && currentScreen === 'vault') {
        renderVault(vaultSearch.value.toLowerCase());
      }
    }, 1000);
  }

  function stopTotpTicker() {
    if (totpInterval) {
      clearInterval(totpInterval);
      totpInterval = null;
    }
  }

  // ── Add / Edit Screen ──────────────────────────────────────────

  btnAdd.addEventListener('click', () => {
    openEditScreen(null);
  });

  btnBack.addEventListener('click', () => {
    showScreen('vault');
  });

  editType.addEventListener('change', () => {
    applyItemTypeFormVisibility(editType.value);
  });

  function applyItemTypeFormVisibility(type) {
    if (type === 'card') {
      groupWebsite.style.display = 'none';
      groupUsername.style.display = 'none';
      groupPassword.style.display = 'none';
      groupTotp.style.display = 'none';
      groupCardFields.style.display = '';
    } else if (type === 'note') {
      groupWebsite.style.display = '';
      $('#group-website label').textContent = 'Title / Identifier';
      groupUsername.style.display = 'none';
      groupPassword.style.display = 'none';
      groupTotp.style.display = 'none';
      groupCardFields.style.display = 'none';
    } else {
      // login
      groupWebsite.style.display = '';
      $('#group-website label').textContent = 'Website URL / Domain';
      groupUsername.style.display = '';
      groupPassword.style.display = '';
      groupTotp.style.display = '';
      groupCardFields.style.display = 'none';
    }
  }

  function openEditScreen(item) {
    editingItemId = item?.id || null;
    editTitle.textContent = item ? 'Edit Item' : 'Add Item';
    editType.value = item?.itemType || 'login';
    applyItemTypeFormVisibility(editType.value);

    editWebsite.value = item?.website || '';
    editUsername.value = item?.username || '';
    editPassword.value = item?.password || '';
    editPassword.type = 'password';
    editTotp.value = item?.totpSecret || '';
    editNotes.value = item?.notes || '';

    editCardholder.value = item?.cardholderName || '';
    editCardnumber.value = item?.cardNumber || '';
    editCardexpiry.value = item?.cardExpiry || '';
    editCardcvv.value = item?.cardCvv || '';

    editError.style.display = 'none';
    updateStrength(editPassword.value);
    showScreen('edit');
  }

  toggleEditPassword.addEventListener('click', () => {
    editPassword.type = editPassword.type === 'password' ? 'text' : 'password';
  });

  btnCopyPw.addEventListener('click', () => {
    copyWithAutoClear(editPassword.value, 'Password copied');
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

  editForm.addEventListener('submit', async (e) => {
    e.preventDefault();

    const type = editType.value;
    const data = {
      id: editingItemId,
      itemType: type,
      website: editWebsite.value.trim(),
      username: editUsername.value.trim(),
      password: editPassword.value,
      totpSecret: editTotp.value.trim(),
      notes: editNotes.value.trim(),
      cardholderName: editCardholder.value.trim(),
      cardNumber: editCardnumber.value.trim(),
      cardExpiry: editCardexpiry.value.trim(),
      cardCvv: editCardcvv.value.trim(),
    };

    if (type === 'login' && !data.password) {
      showError(editError, 'Password is required for logins.');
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

  // ── Standalone Generator Screen ────────────────────────────────

  btnGeneratorNav.addEventListener('click', () => {
    generateNewCredential();
    showScreen('generator');
  });

  btnGenBack.addEventListener('click', () => {
    showScreen('vault');
  });

  let generatorMode = 'password';

  genModePassword.addEventListener('click', () => {
    generatorMode = 'password';
    genModePassword.classList.add('active');
    genModePassphrase.classList.remove('active');
    panelPwControls.style.display = '';
    panelPhraseControls.style.display = 'none';
    generateNewCredential();
  });

  genModePassphrase.addEventListener('click', () => {
    generatorMode = 'passphrase';
    genModePassphrase.classList.add('active');
    genModePassword.classList.remove('active');
    panelPwControls.style.display = 'none';
    panelPhraseControls.style.display = '';
    generateNewCredential();
  });

  genLength.addEventListener('input', () => {
    genLengthValue.textContent = genLength.value;
    generateNewCredential();
  });

  genWords.addEventListener('input', () => {
    genWordsValue.textContent = genWords.value;
    generateNewCredential();
  });

  [genUppercase, genLowercase, genDigits, genSymbols, genAvoidAmbiguous].forEach((el) => {
    el.addEventListener('change', generateNewCredential);
  });

  btnRegenerate.addEventListener('click', generateNewCredential);

  btnCopyGenerated.addEventListener('click', () => {
    copyWithAutoClear(genOutput.textContent, 'Generated password copied');
  });

  async function generateNewCredential() {
    try {
      let options = {};
      if (generatorMode === 'passphrase') {
        options = {
          mode: 'passphrase',
          wordCount: parseInt(genWords.value, 10),
          separator: genSeparator.value || '-',
        };
      } else {
        options = {
          length: parseInt(genLength.value, 10),
          uppercase: genUppercase.checked,
          lowercase: genLowercase.checked,
          digits: genDigits.checked,
          symbols: genSymbols.checked,
          excludeAmbiguous: genAvoidAmbiguous.checked,
        };
      }

      const res = await sendMessage({ type: 'GENERATE_PASSWORD', options });
      genOutput.textContent = res.password;
    } catch {
      genOutput.textContent = 'Error generating password';
    }
  }

  // ── Settings Screen ────────────────────────────────────────────

  btnSettings.addEventListener('click', async () => {
    try {
      const status = await sendMessage({ type: 'GET_STATUS' });
      settingsEmail.textContent = status.email || '—';
      if (status.serverUrl) {
        settingServerUrl.value = status.serverUrl;
      }
      if (status.autoLockMinutes) {
        settingLockTimeout.value = String(status.autoLockMinutes);
      }
    } catch {
      settingsEmail.textContent = '—';
    }
    showScreen('settings');
  });

  btnSettingsBack.addEventListener('click', () => {
    showScreen('vault');
  });

  settingLockTimeout.addEventListener('change', async () => {
    const mins = parseInt(settingLockTimeout.value, 10);
    await sendMessage({ type: 'SET_LOCK_TIMEOUT', minutes: mins });
    showToast(`Auto-lock set to ${mins} minutes`);
  });

  settingServerUrl.addEventListener('change', async () => {
    const url = settingServerUrl.value.trim() || 'http://localhost:3000';
    await sendMessage({ type: 'SET_SERVER_URL', url });
    showToast('Server URL updated');
  });

  // ── Import from Google Password Manager (CSV) ─────────────────

  async function processCsvImport(csvText) {
    if (!csvText || !csvText.trim()) {
      showToast('Selected or pasted CSV is empty.');
      return false;
    }

    showToast('Encrypting & importing credentials from Google...', 10000);

    try {
      const res = await sendMessage({ type: 'IMPORT_GOOGLE_CSV', csvText });
      showToast(`✓ Successfully imported ${res.importedCount} passwords!`, 5000);
      if (importPasteText) importPasteText.value = '';
      await loadVault();
      showScreen('vault');
      return true;
    } catch (err) {
      showToast(`Google import failed: ${err.message}`, 6000);
      return false;
    }
  }

  function handleCsvFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async (event) => {
      await processCsvImport(event.target.result);
    };
    reader.onerror = () => {
      showToast('Failed to read the selected CSV file.', 4000);
    };
    reader.readAsText(file);
  }

  if (btnOpenTab) {
    btnOpenTab.addEventListener('click', () => {
      chrome.windows.create({
        url: chrome.runtime.getURL('popup/popup.html'),
        type: 'popup',
        width: 400,
        height: 600,
      });
    });
  }

  if (btnImportBack) {
    btnImportBack.addEventListener('click', () => {
      showScreen('vault');
    });
  }

  if (btnEmptyImportGoogle) {
    btnEmptyImportGoogle.addEventListener('click', () => {
      showScreen('import');
    });
  }

  if (btnImportGoogle) {
    btnImportGoogle.addEventListener('click', () => {
      showScreen('import');
    });
  }

  if (btnImportSelectFile) {
    btnImportSelectFile.addEventListener('click', async () => {
      let mainWinId = null;
      try {
        const cur = await chrome.windows.getCurrent();
        mainWinId = cur?.id || null;
      } catch {}

      const pickerUrl = chrome.runtime.getURL(`popup/picker.html?mainWindowId=${mainWinId || ''}`);
      chrome.windows.create({
        url: pickerUrl,
        type: 'popup',
        width: 380,
        height: 280,
        focused: true,
      });
    });
  }

  btnExportVault.addEventListener('click', async () => {
    try {
      const res = await sendMessage({ type: 'EXPORT_VAULT' });
      const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `passbox-export-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('Vault exported successfully');
    } catch (err) {
      showToast('Export failed');
    }
  });

  btnImportVault.addEventListener('click', () => {
    fileImport.click();
  });

  fileImport.addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = async (event) => {
      try {
        const json = JSON.parse(event.target.result);
        const items = Array.isArray(json) ? json : json.items;
        if (!items || !Array.isArray(items)) {
          throw new Error('Unrecognized JSON format.');
        }

        const res = await sendMessage({ type: 'IMPORT_VAULT', items });
        showToast(`Imported ${res.importedCount} items`);
        await loadVault();
        showScreen('vault');
      } catch (err) {
        showToast(`Import error: ${err.message}`);
      }
    };
    reader.readAsText(file);
    fileImport.value = '';
  });

  btnEmptyTrash.addEventListener('click', async () => {
    if (confirm('Permanently purge all items in Trash? This cannot be undone.')) {
      try {
        const res = await sendMessage({ type: 'EMPTY_TRASH' });
        showToast(res.message || 'Trash emptied');
        await loadVault();
      } catch (err) {
        showToast('Failed to empty trash');
      }
    }
  });

  btnLock.addEventListener('click', lockVaultAndReturn);
  btnLockNow.addEventListener('click', lockVaultAndReturn);

  async function lockVaultAndReturn() {
    await sendMessage({ type: 'LOCK' });
    showScreen('auth');
    showToast('Vault locked');
  }

  btnLogout.addEventListener('click', async () => {
    await sendMessage({ type: 'LOCK' });
    await chrome.storage.local.clear();
    authEmail.value = '';
    showScreen('auth');
    showToast('Logged out');
  });

  // ── Pending Save Prompt ────────────────────────────────────────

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
    } catch {
      showToast('Failed to save');
    }

    await chrome.storage.session.remove('pendingCredential');
    savePrompt.style.display = 'none';
    pendingCredential = null;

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

  // ── Event Listeners ────────────────────────────────────────────

  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === 'VAULT_LOCKED') {
      showScreen('auth');
    } else if (message.type === 'GOOGLE_AUTH_READY') {
      applyGoogleAuth(message.code, message.email);
    }
  });

  // ── Utilities ──────────────────────────────────────────────────

  function extractDomain(url) {
    if (!url) return '';
    try {
      return new URL(url.includes('://') ? url : `https://${url}`).hostname.replace(/^www\./, '');
    } catch {
      return url;
    }
  }

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str || '';
    return div.innerHTML;
  }

  // ── Drag & Drop CSV Import Support ─────────────────────────────

  window.addEventListener('dragover', (e) => {
    e.preventDefault();
    e.stopPropagation();
  });

  window.addEventListener('drop', async (e) => {
    e.preventDefault();
    e.stopPropagation();

    const file = e.dataTransfer?.files?.[0];
    if (file) {
      handleCsvFile(file);
    }
  });

  // ── Initialization ─────────────────────────────────────────────

  async function init() {
    const params = new URLSearchParams(window.location.search);
    const viewParam = params.get('view');

    try {
      const status = await sendMessage({ type: 'GET_STATUS' });
      if (status.isAuthenticated) {
        await loadVault();
        const toastSess = await chrome.storage.session.get('pendingImportToast');
        if (toastSess?.pendingImportToast) {
          showToast(toastSess.pendingImportToast, 5000);
          await chrome.storage.session.remove('pendingImportToast');
        }
        if (viewParam === 'import') {
          showScreen('import');
        } else {
          showScreen('vault');
        }
        await checkPendingCredential();
      } else {
        showScreen('auth');
        const sess = await chrome.storage.session.get('pendingGoogleAuth');
        if (sess?.pendingGoogleAuth) {
          applyGoogleAuth(sess.pendingGoogleAuth.code, sess.pendingGoogleAuth.email);
        }
      }
    } catch {
      showScreen('auth');
    }
  }

  init();
})();
