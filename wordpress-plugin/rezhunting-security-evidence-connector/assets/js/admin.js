/* RezHunting Security Evidence Connector - admin scan driver.
 * No framework and no polling leak: a running scan lives in a WordPress
 * option, so a reload or a dropped request only needs to keep stepping.
 * Config arrives through wp_localize_script() as window.rpscanCfg.
 */
(function () {
	'use strict';

document.addEventListener('DOMContentLoaded', function () {
	var root = document.getElementById('rpscan-scan');
	if (!root) { return; }
	var cfg = window.rpscanCfg || {};
	var box = document.getElementById('rpscan-progress');
	var bar = document.getElementById('rpscan-bar-fill');
	var stage = document.getElementById('rpscan-stage');
	var counts = document.getElementById('rpscan-counts');
	var log = document.getElementById('rpscan-log');
	var buttons = root.querySelectorAll('button[data-mode]');
	var cancel = document.getElementById('rpscan-cancel');
	var busy = false;

	function setBusy(state) {
		busy = state;
		buttons.forEach(function (b) { b.disabled = state; });
		if (cancel) { cancel.disabled = !state; }
	}
	function paint(p) {
		box.classList.add('is-on');
		bar.style.width = (p.percent || 0) + '%';
		stage.textContent = p.status === 'running'
			? 'Running ' + (p.done || 0) + ' / ' + (p.total || 0) + ' checks' + (p.current ? ' — ' + p.current : '')
			: 'Scan ' + p.status + ' — ' + (p.done || 0) + ' / ' + (p.total || 0) + ' checks, ' + (p.runtime || 0) + 's';
		if (counts) {
			var c = p.counts || {};
			counts.textContent = 'PASS ' + (c.pass || 0) + ' · WARN ' + (c.warn || 0) + ' · FAIL ' + (c.fail || 0) +
				' · NOT RUN ' + (c.not_run || 0) + ' · N/A ' + (c.not_applicable || 0) + ' · ERROR ' + (c.error || 0);
		}
		if (log && p.recent) {
			log.innerHTML = '';
			p.recent.forEach(function (r) {
				var li = document.createElement('li');
				li.textContent = r.status.toUpperCase() + ' · ' + r.title + ' (' + r.id + ')';
				log.appendChild(li);
			});
		}
	}
	function call(action, mode) {
		return fetch(cfg.root + 'admin/scan', {
			method: 'POST',
			credentials: 'same-origin',
			headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': cfg.nonce },
			body: JSON.stringify({ action: action, mode: mode || '' })
		}).then(function (r) {
			if (!r.ok) { throw new Error('HTTP ' + r.status); }
			return r.json();
		});
	}
	// Resume-safe stepping: a running scan lives in a WordPress option, so a
	// reload, a lost tab or a dropped request only needs to keep stepping.
	function stepLoop() {
		var tick = function () {
			call('step').then(function (next) {
				paint(next);
				if (next.status === 'running') { setTimeout(tick, 120); return; }
				setBusy(false);
				stage.textContent += ' — reloading results…';
				setTimeout(function () { window.location.href = cfg.dash; }, 900);
			}).catch(function (e) {
				stage.textContent = 'Scan stopped: ' + e.message + ' — reload to resume';
				setBusy(false);
			});
		};
		setTimeout(tick, 60);
	}
	function run(mode) {
		if (busy) { return; }
		setBusy(true);
		call('start', mode).then(function (p) {
			paint(p);
			if (p.status === 'busy') {
				// Another tab (or a reload) owns the run: resume it instead of starting a second one.
				stage.textContent = 'Resuming the scan that is already running…';
				stepLoop();
				return;
			}
			stepLoop();
		}).catch(function (e) {
			stage.textContent = 'Could not start the scan: ' + e.message;
			setBusy(false);
		});
	}
	buttons.forEach(function (b) {
		b.addEventListener('click', function (e) { e.preventDefault(); run(b.getAttribute('data-mode')); });
	});
	if (cancel) {
		cancel.addEventListener('click', function (e) {
			e.preventDefault();
			call('cancel').then(function (p) { paint(p); setBusy(false); });
		});
	}
	var wrap = document.querySelector('.rpscan-wrap');
	var theme = document.getElementById('rpscan-theme');
	function applyTheme(dark) {
		if (!wrap) { return; }
		wrap.classList.toggle('rpscan-dark', dark);
		if (theme) {
			theme.textContent = dark ? 'Light mode' : 'Dark mode';
			theme.setAttribute('aria-pressed', dark ? 'true' : 'false');
		}
		try { window.localStorage.setItem('rpscan-theme', dark ? 'dark' : 'light'); } catch (e) {}
	}
	if (theme) {
		theme.addEventListener('click', function (e) {
			e.preventDefault();
			applyTheme(!wrap.classList.contains('rpscan-dark'));
		});
	}
	try {
		if (window.localStorage.getItem('rpscan-theme') === 'dark') { applyTheme(true); }
	} catch (e) {}

	// On page load, adopt a scan that is still running (reload / interrupted tab).
	call('status').then(function (p) {
		if (p.status === 'running') { setBusy(true); paint(p); stepLoop(); }
	}).catch(function () {});
});
}());
