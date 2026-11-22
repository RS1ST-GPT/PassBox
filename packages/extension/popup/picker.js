(function () {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  const mainWindowId = parseInt(params.get('mainWindowId'), 10) || null;

  const fileInput = document.getElementById('file-input');
  const statusTitle = document.getElementById('status-title');
  const statusSub = document.getElementById('status-sub');
  const statusSpinner = document.getElementById('status-spinner');
  const btnManual = document.getElementById('btn-manual-pick');
  const btnCancel = document.getElementById('btn-cancel');
  const errorBox = document.getElementById('error-box');

  function sendMessage(message) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage(message, (response) => {
        if (chrome.runtime.lastError) {
          return reject(new Error(chrome.runtime.lastError.message));
        }
        if (response && response.error) {
          return reject(new Error(response.error));
        }
        resolve(response);
      });
    });
  }

  // Trigger file picker
  function triggerPicker() {
    fileInput.click();
  }

  // Auto-trigger on load
  setTimeout(triggerPicker, 150);

  // If dialog was closed without selecting or auto-trigger suppressed, show button
  setTimeout(() => {
    if (btnManual && statusTitle.textContent.includes('Opening')) {
      statusTitle.textContent = 'Select Chrome CSV';
      btnManual.style.display = 'inline-block';
    }
  }, 1200);

  if (btnManual) {
    btnManual.addEventListener('click', () => {
      fileInput.click();
    });
  }

  if (btnCancel) {
    btnCancel.addEventListener('click', async () => {
      await finishAndReopen(null);
    });
  }

  fileInput.addEventListener('cancel', async () => {
    setTimeout(async () => {
      await finishAndReopen(null);
    }, 200);
  });

  fileInput.addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) {
      await finishAndReopen(null);
      return;
    }

    statusTitle.textContent = 'Encrypting & Importing...';
    statusSub.textContent = 'Encrypting credentials client-side with AES-256-GCM.';
    if (btnManual) btnManual.style.display = 'none';
    if (btnCancel) btnCancel.style.display = 'none';

    const reader = new FileReader();
    reader.onload = async (event) => {
      try {
        const csvText = event.target.result;
        const res = await sendMessage({ type: 'IMPORT_GOOGLE_CSV', csvText });
        statusTitle.textContent = '✓ Import Complete!';
        statusSub.textContent = `Successfully imported ${res.importedCount} passwords. Returning to vault...`;
        statusSpinner.style.display = 'none';

        await finishAndReopen(res.importedCount);
      } catch (err) {
        statusSpinner.style.display = 'none';
        statusTitle.textContent = 'Import Failed';
        statusSub.textContent = 'An error occurred during import.';
        errorBox.textContent = err.message || 'Unknown error';
        errorBox.style.display = 'block';
        if (btnCancel) {
          btnCancel.style.display = 'inline-block';
          btnCancel.textContent = 'Close';
        }
        if (btnManual) {
          btnManual.style.display = 'inline-block';
          btnManual.textContent = 'Try Another File';
        }
      }
    };
    reader.onerror = () => {
      statusSpinner.style.display = 'none';
      statusTitle.textContent = 'File Read Error';
      statusSub.textContent = 'Could not read the selected CSV file.';
      if (btnCancel) btnCancel.style.display = 'inline-block';
    };
    reader.readAsText(file);
  });

  async function finishAndReopen(importedCount) {
    try {
      await sendMessage({
        type: 'IMPORT_COMPLETE_REOPEN_POPUP',
        mainWindowId,
        importedCount,
      });
    } catch {}
    window.close();
  }
})();
