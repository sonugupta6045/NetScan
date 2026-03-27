/* ═══════════════════════════════════════════════════
   NetScan — Client-side JavaScript
   ═══════════════════════════════════════════════════ */

// ── Live Scan AJAX Polling ──
function startScan() {
    const networkInput = document.getElementById('scan-network');
    const network = networkInput ? networkInput.value : '192.168.1.0/24';
    const btn = document.getElementById('btn-start-scan');
    if (btn) { btn.disabled = true; btn.textContent = '⏳ Scanning...'; }

    fetch('/scan/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'network=' + encodeURIComponent(network)
    })
    .then(r => r.json())
    .then(data => {
        if (data.error) {
            alert(data.error);
            if (btn) { btn.disabled = false; btn.textContent = '▶ Start Scan'; }
            return;
        }
        pollScanStatus();
    })
    .catch(err => {
        console.error(err);
        if (btn) { btn.disabled = false; btn.textContent = '▶ Start Scan'; }
    });
}

function pollScanStatus() {
    const interval = setInterval(() => {
        fetch('/scan/status')
        .then(r => r.json())
        .then(data => {
            // Update counters
            updateCounter('hosts-counter', data.hosts_found);
            updateCounter('ports-counter', data.ports_found);
            updateCounter('cves-counter', data.cves_found);

            // Update progress text
            const progressEl = document.getElementById('scan-progress');
            if (progressEl) progressEl.textContent = data.progress;

            // Update progress bar
            const progressBar = document.getElementById('scan-progress-bar');
            if (progressBar) {
                if (data.running) {
                    progressBar.style.width = '100%';
                    progressBar.classList.add('animated');
                } else {
                    // ── FIXED: Reset progress bar when scan completes ──
                    progressBar.classList.remove('animated');
                    if (data.progress === 'Complete' || data.progress.startsWith('Complete')) {
                        progressBar.style.width = '100%';
                        // After 2 seconds, reset the bar
                        setTimeout(() => {
                            progressBar.style.width = '0%';
                        }, 2000);
                    } else {
                        progressBar.style.width = '0%';
                    }
                }
            }

            // Update terminal feed
            const feed = document.getElementById('scan-feed');
            if (feed && data.log) {
                feed.innerHTML = data.log.map(line => {
                    let cls = '';
                    if (line.includes('✅')) cls = 'success';
                    if (line.includes('❌') || line.includes('⚠')) cls = 'error';
                    return `<div class="line ${cls}">${line}</div>`;
                }).join('');
                feed.scrollTop = feed.scrollHeight;
            }

            // Stop polling when done
            if (!data.running) {
                clearInterval(interval);
                const btn = document.getElementById('btn-start-scan');
                if (btn) { btn.disabled = false; btn.textContent = '▶ Start Scan'; }
                if (data.error) {
                    const progressEl = document.getElementById('scan-progress');
                    if (progressEl) progressEl.textContent = '❌ Error: ' + data.error;
                }
            }
        })
        .catch(() => clearInterval(interval));
    }, 1500);
}

function updateCounter(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
}

// ── Host Accordion Toggle ──
function toggleAccordion(id) {
    const body = document.getElementById(id);
    if (body) body.classList.toggle('open');
}

// ── Alert Rule Toggle ──
function toggleRule(ruleId, enabled) {
    const form = document.createElement('form');
    form.method = 'POST';
    form.innerHTML = `
        <input type="hidden" name="action" value="toggle_rule">
        <input type="hidden" name="rule_id" value="${ruleId}">
        <input type="hidden" name="enabled" value="${enabled ? '1' : '0'}">
    `;
    document.body.appendChild(form);
    form.submit();
}

// ── Flash Message Auto-dismiss ──
document.addEventListener('DOMContentLoaded', () => {
    const flashes = document.querySelectorAll('.flash');
    flashes.forEach(f => {
        setTimeout(() => {
            f.style.opacity = '0';
            f.style.transition = 'opacity 0.3s';
            setTimeout(() => f.remove(), 300);
        }, 4000);
    });

    // Auto-start polling if scan is already running on page load
    const progressEl = document.getElementById('scan-progress');
    const btn = document.getElementById('btn-start-scan');
    if (progressEl && btn && btn.disabled) {
        pollScanStatus();
    }
});
