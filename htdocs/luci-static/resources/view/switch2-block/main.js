'use strict';
'require view';
'require form';
'require uci';
'require fs';
'require ui';

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('switch2-block'),
			uci.load('network').catch(function() { return null; }),
			uci.load('dhcp').catch(function() { return null; }),
			fs.stat('/sbin/fw4').then(function() { return true; }).catch(function() {
				return fs.stat('/usr/sbin/fw4').then(function() { return true; }).catch(function() { return false; });
			})
		]);
	},

	detectNetworkDefaults: function() {
		var rawIp = uci.get('network', 'lan', 'ipaddr') || '';
		if (Array.isArray(rawIp)) {
			rawIp = rawIp[0] || '';
		}
		var detectedLanIp = String(rawIp).trim().split(' ')[0].split('/')[0];
		var detectedSpoofIp = '';
		var prefix = '';

		if (detectedLanIp && detectedLanIp.split('.').length === 4) {
			var parts = detectedLanIp.split('.');
			prefix = parts.slice(0, 3).join('.');
			detectedSpoofIp = (parts[3] === '254') ? (prefix + '.253') : (prefix + '.254');
		}

		return {
			lanIp: detectedLanIp,
			spoofIp: detectedSpoofIp,
			prefix: prefix
		};
	},

	normalizeDomains: function(rawDomains, fallbackList) {
		var arr = Array.isArray(rawDomains) ? rawDomains : (rawDomains ? [rawDomains] : []);
		var res = [];
		for (var i = 0; i < arr.length; i++) {
			var d = String(arr[i] || '').trim();
			if (d !== '' && res.indexOf(d) === -1) {
				res.push(d);
			}
		}
		return res.length > 0 ? res : (fallbackList || []);
	},

	getConfiguredMacs: function() {
		var devices = uci.sections('switch2-block', 'device') || [];
		var macs = [];
		for (var i = 0; i < devices.length; i++) {
			var m = String((devices[i] && devices[i].mac) || '').trim().toUpperCase().replace(/\s+/g, '');
			if (m !== '' && macs.indexOf(m) === -1) {
				macs.push(m);
			}
		}
		return macs;
	},

	hasUnsavedDeviceChanges: function(devGridSection) {
		var changes = uci.changes();
		if (changes && changes['switch2-block']) {
			var secChanges = changes['switch2-block'];
			for (var k in secChanges) {
				if (Object.prototype.hasOwnProperty.call(secChanges, k)) {
					var st = uci.get('switch2-block', k);
					if (!st || st['.type'] === 'device') {
						return true;
					}
				}
			}
		}
		if (devGridSection && typeof devGridSection.cfgsections === 'function') {
			var curSids = devGridSection.cfgsections();
			var savedSids = (uci.sections('switch2-block', 'device') || []).map(function(s) { return s['.name']; });
			if (curSids.length !== savedSids.length) {
				return true;
			}
		}
		return false;
	},

	hasUnsavedConfig: function(opts, devSection, netDefaults) {
		var savedEnabled = uci.get('switch2-block', 'global', 'enabled') || '0';
		var savedWorkMode = uci.get('switch2-block', 'global', 'work_mode') || 'block_spoof';
		var savedForceDhcp = uci.get('switch2-block', 'global', 'force_dhcp') || '0';
		var savedBlockWan = uci.get('switch2-block', 'global', 'block_wan');
		if (savedBlockWan === undefined || savedBlockWan === null || savedBlockWan === '') {
			savedBlockWan = '1';
		}
		var savedLanIp = uci.get('switch2-block', 'global', 'lan_ip') || netDefaults.lanIp || '';
		var savedRedirectDns = uci.get('switch2-block', 'global', 'redirect_dns') || savedLanIp || netDefaults.lanIp || '';
		var savedSpoofIp = uci.get('switch2-block', 'global', 'spoof_ip') || netDefaults.spoofIp || '';
		var savedFwMode = uci.get('switch2-block', 'global', 'fw_mode') || 'firewall_user';
		var savedSpoofDomains = this.normalizeDomains(
			uci.get('switch2-block', 'global', 'spoof_domain'),
			['ctest.p01.ctest.srv.nintendo.net']
		);
		var savedBlockDomains = this.normalizeDomains(
			uci.get('switch2-block', 'global', 'block_domain'),
			[]
		);

		var curEnabled = opts.enableOpt ? opts.enableOpt.formvalue('global') : savedEnabled;
		var curWorkMode = opts.workModeOpt ? (opts.workModeOpt.formvalue('global') || savedWorkMode) : savedWorkMode;
		var curForceDhcp = opts.forceDhcpOpt ? opts.forceDhcpOpt.formvalue('global') : savedForceDhcp;
		var curBlockWan = opts.blockWanOpt ? (opts.blockWanOpt.formvalue('global') || savedBlockWan) : savedBlockWan;
		var curLanIp = opts.lanOpt ? (opts.lanOpt.formvalue('global') || savedLanIp) : savedLanIp;
		var curRedirectDns = opts.redirectDnsOpt ? (opts.redirectDnsOpt.formvalue('global') || curLanIp || savedRedirectDns) : savedRedirectDns;
		var curSpoofIp = opts.spoofOpt ? (opts.spoofOpt.formvalue('global') || savedSpoofIp) : savedSpoofIp;
		var curFwMode = opts.fwModeOpt ? (opts.fwModeOpt.formvalue('global') || savedFwMode) : savedFwMode;
		var curSpoofDomains = this.normalizeDomains(
			opts.spoofDomainOpt ? opts.spoofDomainOpt.formvalue('global') : savedSpoofDomains,
			['ctest.p01.ctest.srv.nintendo.net']
		);
		var curBlockDomains = this.normalizeDomains(
			opts.blockDomainOpt ? opts.blockDomainOpt.formvalue('global') : savedBlockDomains,
			[]
		);

		var pendingChanges = uci.changes();
		var hasPendingUci = pendingChanges && pendingChanges['switch2-block'] && Object.keys(pendingChanges['switch2-block']).length > 0;

		return !!(
			hasPendingUci ||
			this.hasUnsavedDeviceChanges(devSection) ||
			curEnabled !== savedEnabled ||
			curWorkMode !== savedWorkMode ||
			curForceDhcp !== savedForceDhcp ||
			curBlockWan !== savedBlockWan ||
			curLanIp !== savedLanIp ||
			curRedirectDns !== savedRedirectDns ||
			curSpoofIp !== savedSpoofIp ||
			curFwMode !== savedFwMode ||
			JSON.stringify(curSpoofDomains) !== JSON.stringify(savedSpoofDomains) ||
			JSON.stringify(curBlockDomains) !== JSON.stringify(savedBlockDomains)
		);
	},

	setRowInteractive: function(rowEl, active) {
		if (!rowEl) return;
		rowEl.style.opacity = active ? '1' : '0.48';
		rowEl.style.transition = 'opacity 0.2s ease';
		var controls = rowEl.querySelectorAll('input, select, textarea, button');
		for (var i = 0; i < controls.length; i++) {
			controls[i].disabled = !active;
		}
	},

	setButtonDisabledState: function(btn, disabled) {
		if (!btn) return;
		btn.disabled = !!disabled;
		if (disabled) {
			btn.setAttribute('disabled', 'disabled');
			btn.style.opacity = '0.5';
			btn.style.cursor = 'not-allowed';
		} else {
			btn.removeAttribute('disabled');
			btn.style.opacity = '';
			btn.style.cursor = '';
		}
	},

	getOptionRow: function(rootEl, optionName) {
		if (!rootEl) return null;
		var widget = rootEl.querySelector('[data-widget-id*="cbid.switch2-block.global.' + optionName + '"], [id*="cbid.switch2-block.global.' + optionName + '"]');
		if (!widget) return null;
		return widget.closest('.cbi-value') || widget.parentElement;
	},

	syncWorkModeState: function(rootEl, mode, enabled) {
		if (!rootEl) return;
		var isEnabled = (enabled === '1');
		var isBlockSpoof = (mode !== 'dns_redirect');
		var isDnsRedirect = (mode === 'dns_redirect');

		var mode1Rows = [
			this.getOptionRow(rootEl, '_mode1_header'),
			this.getOptionRow(rootEl, 'block_wan'),
			this.getOptionRow(rootEl, '_test_btn')
		];
		for (var i = 0; i < mode1Rows.length; i++) {
			this.setRowInteractive(mode1Rows[i], isBlockSpoof);
		}

		var mode2Rows = [
			this.getOptionRow(rootEl, '_mode2_header'),
			this.getOptionRow(rootEl, 'redirect_dns'),
			this.getOptionRow(rootEl, '_test_redirect_btn'),
			this.getOptionRow(rootEl, '_custom_domain_test')
		];
		for (var j = 0; j < mode2Rows.length; j++) {
			this.setRowInteractive(mode2Rows[j], isDnsRedirect);
		}

		var canRunSpoofTest = isEnabled && isBlockSpoof;
		var canRunRedirectTest = isEnabled && isDnsRedirect;

		var spoofRow = this.getOptionRow(rootEl, '_test_btn');
		if (spoofRow) {
			var spoofBtns = spoofRow.querySelectorAll('button, input[type="button"]');
			for (var s = 0; s < spoofBtns.length; s++) {
				this.setButtonDisabledState(spoofBtns[s], !canRunSpoofTest);
			}
		}

		var redirectRow = this.getOptionRow(rootEl, '_test_redirect_btn');
		if (redirectRow) {
			var redirectBtns = redirectRow.querySelectorAll('button, input[type="button"]');
			for (var r = 0; r < redirectBtns.length; r++) {
				this.setButtonDisabledState(redirectBtns[r], !canRunRedirectTest);
			}
		}

		var customInput = rootEl.querySelector('#sw2-custom-domain-input');
		if (customInput) {
			customInput.disabled = !canRunRedirectTest;
			customInput.style.opacity = canRunRedirectTest ? '1' : '0.55';
		}
		var customBtn = rootEl.querySelector('#sw2-custom-domain-btn');
		if (customBtn) {
			this.setButtonDisabledState(customBtn, !canRunRedirectTest);
		}

		var allButtons = rootEl.querySelectorAll('button, input[type="button"]');
		for (var b = 0; b < allButtons.length; b++) {
			var btn = allButtons[b];
			var txt = (btn.textContent || btn.value || '').trim();
			if (txt === _('Run Connectivity Self-Test') || txt === '立即测试伪装服务') {
				this.setButtonDisabledState(btn, !canRunSpoofTest);
			} else if (txt === _('Verify DNS Redirection') || txt === '开始域名重定向验证') {
				this.setButtonDisabledState(btn, !canRunRedirectTest);
			}
		}
	},

	getCurrentFormState: function(opts) {
		var savedEnabled = uci.get('switch2-block', 'global', 'enabled') || '0';
		var savedWorkMode = uci.get('switch2-block', 'global', 'work_mode') || 'block_spoof';
		var enabled = savedEnabled;
		var mode = savedWorkMode;

		if (opts && opts.enableOpt && typeof opts.enableOpt.formvalue === 'function') {
			var fvEnabled = opts.enableOpt.formvalue('global');
			if (fvEnabled !== undefined && fvEnabled !== null) {
				enabled = String(fvEnabled);
			}
		}
		if (opts && opts.workModeOpt && typeof opts.workModeOpt.formvalue === 'function') {
			var fvMode = opts.workModeOpt.formvalue('global');
			if (fvMode) {
				mode = String(fvMode);
			}
		}
		return { enabled: enabled, mode: mode };
	},

	saveRememberedTestDomain: function(domain) {
		var clean = String(domain || '').trim();
		try {
			if (window.localStorage) {
				if (clean) {
					window.localStorage.setItem('sw2_custom_test_domain', clean);
				} else {
					window.localStorage.removeItem('sw2_custom_test_domain');
				}
			}
		} catch (e) {}
	},

	loadRememberedTestDomain: function() {
		try {
			if (window.localStorage) {
				return window.localStorage.getItem('sw2_custom_test_domain') || '';
			}
		} catch (e) {}
		return '';
	},

	queryRedirectFirewallIpv6Status: function(isFw4, curFwMode, macs) {
		var fw4Flag = !!isFw4;
		var effectiveFwMode = fw4Flag ? curFwMode : 'firewall_user';
		var targetFwFile = (fw4Flag && effectiveFwMode === 'nftables_d')
			? '/etc/nftables.d/99-switch2-block.nft'
			: '/etc/firewall.user';

		if (!macs || macs.length === 0) {
			return Promise.resolve({
				state: 'no_mac',
				targetFile: targetFwFile,
				macCount: 0,
				kernelCount: 0,
				packetCount: 0,
				shadowed: false,
				detail: ''
			});
		}

		var fileCheck = fs.read(targetFwFile).then(function(content) {
			var text = content || '';
			return text.indexOf('Block_Switch2_IPv6_Forward') !== -1 || text.indexOf('Block_Switch2_All_Forward') !== -1;
		}).catch(function() {
			return false;
		});

		var parseMatchedRules = function(rawText) {
			var matchedLines = [];
			var totalPackets = 0;
			if (!rawText) {
				return { lines: matchedLines, packets: totalPackets };
			}
			var normalized = rawText.replace(/\r\n/g, '\n');
			var mFw = normalized.match(/=== FW_ACTIVE_RULES ===\s*\n([\s\S]*)$/);
			var fwActiveRules = mFw && mFw[1] ? mFw[1].trim() : normalized.trim();
			var lines = fwActiveRules.split('\n');
			for (var i = 0; i < lines.length; i++) {
				var l = lines[i].trim();
				if (l !== '' && (l.indexOf('Block_Switch2_IPv6_Forward') !== -1 || l.indexOf('Block_Switch2_All_Forward') !== -1)) {
					matchedLines.push(l);
					var mNftPkt = l.match(/packets\s+(\d+)/);
					if (mNftPkt && mNftPkt[1]) {
						totalPackets += parseInt(mNftPkt[1], 10) || 0;
					} else {
						var mIptPkt = l.match(/^(\d+)\s+\d+/);
						if (mIptPkt && mIptPkt[1]) {
							totalPackets += parseInt(mIptPkt[1], 10) || 0;
						}
					}
				}
			}
			return { lines: matchedLines, packets: totalPackets };
		};

		var kernelCheck = fs.exec('/usr/libexec/switch2-block/test.sh', ['127.0.0.1']).then(function(res) {
			var rawOut = (res && ((res.stdout || '') + (res.stderr || ''))) || '';
			var parsed = parseMatchedRules(rawOut);
			if (parsed.lines.length > 0) {
				return parsed;
			}
			var fbBin = fw4Flag ? '/usr/sbin/nft' : '/usr/sbin/ip6tables';
			var fbArgs = fw4Flag ? ['list', 'ruleset'] : ['-S', 'FORWARD'];
			return fs.exec(fbBin, fbArgs).catch(function() {
				return fw4Flag
					? fs.exec('/sbin/nft', ['list', 'ruleset']).catch(function() { return { stdout: '' }; })
					: fs.exec('/sbin/ip6tables', ['-S', 'FORWARD']).catch(function() { return { stdout: '' }; });
			}).then(function(fbRes) {
				return parseMatchedRules((fbRes && ((fbRes.stdout || '') + (fbRes.stderr || ''))) || '');
			});
		}).catch(function() {
			return { lines: [], packets: 0 };
		});

		return Promise.all([fileCheck, kernelCheck]).then(function(res) {
			var fwRuleInFile = !!res[0];
			var kInfo = res[1] || { lines: [], packets: 0 };
			var fwActiveCount = kInfo.lines.length;
			var fwState = 'missing';

			if (fwRuleInFile && fwActiveCount > 0) {
				fwState = 'active';
			} else if (fwRuleInFile && fwActiveCount === 0) {
				fwState = 'not_loaded';
			}

			return {
				state: fwState,
				targetFile: targetFwFile,
				macCount: macs.length,
				kernelCount: fwActiveCount,
				packetCount: kInfo.packets,
				shadowed: false,
				detail: kInfo.lines.join('\n')
			};
		});
	},

	runCustomDomainTest: function(opts, devSection, netDefaults, domainInput, resultBox) {
		var state = this.getCurrentFormState(opts);
		if (state.enabled !== '1' || state.mode !== 'dns_redirect') {
			return;
		}

		if (!domainInput || !resultBox) return;
		var domain = String(domainInput.value || '').trim();
		if (!domain) {
			resultBox.style.color = '#d9534f';
			resultBox.textContent = _('Please enter a domain name first.');
			return;
		}

		this.saveRememberedTestDomain(domain);

		var curSpoofIp = (opts.spoofOpt ? opts.spoofOpt.formvalue('global') : '') || uci.get('switch2-block', 'global', 'spoof_ip') || netDefaults.spoofIp || '';
		if (!curSpoofIp) {
			resultBox.style.color = '#d9534f';
			resultBox.textContent = _('Spoof Helper IP is empty.');
			return;
		}

		var spoofDomains = this.normalizeDomains(
			opts.spoofDomainOpt ? opts.spoofDomainOpt.formvalue('global') : uci.get('switch2-block', 'global', 'spoof_domain'),
			['ctest.p01.ctest.srv.nintendo.net']
		);
		var blockDomains = this.normalizeDomains(
			opts.blockDomainOpt ? opts.blockDomainOpt.formvalue('global') : uci.get('switch2-block', 'global', 'block_domain'),
			[]
		);

		var matchDomainRule = function(host, list) {
			var h = host.toLowerCase().replace(/\.$/, '');
			for (var i = 0; i < list.length; i++) {
				var rule = String(list[i] || '').toLowerCase().replace(/^\.+|\.+$/g, '');
				if (!rule) continue;
				if (h === rule || (h.length > rule.length && h.slice(-(rule.length + 1)) === '.' + rule)) {
					return rule;
				}
			}
			return '';
		};

		var matchedSpoofRule = matchDomainRule(domain, spoofDomains);
		var matchedBlockRule = matchedSpoofRule ? '' : matchDomainRule(domain, blockDomains);
		var role = matchedSpoofRule ? 'spoof' : (matchedBlockRule ? 'block' : 'normal');
		var expectedHint = role === 'spoof'
			? curSpoofIp
			: (role === 'block' ? '127.0.0.1' : _('Upstream DNS normal IP'));

		resultBox.style.color = '#555555';
		resultBox.textContent = _('Querying %s via %s (expected: %s)...').format(domain, curSpoofIp, expectedHint);

		var queryRole = (role === 'normal') ? 'block' : role;
		return fs.exec('/usr/libexec/switch2-block/test_redirect.sh', [curSpoofIp, queryRole, domain]).then(function(res) {
			var lineOut = ((res && ((res.stdout || '') + (res.stderr || ''))) || '').trim();
			var lines = lineOut.split('\n');
			var itemLine = '';
			for (var i = 0; i < lines.length; i++) {
				if (lines[i].trim().indexOf('ITEM|') === 0) {
					itemLine = lines[i].trim();
					break;
				}
			}
			var parts = (itemLine || lineOut).split('|');
			var actual = parts[4] || 'NONE';
			var status = parts[5] || 'FAIL_NO_ANSWER';

			if (role === 'spoof') {
				if (status === 'OK') {
					resultBox.style.color = '#2e7d32';
					resultBox.textContent = _('[OK - Spoof] %s -> %s (matched rule: %s)').format(domain, actual, matchedSpoofRule);
				} else {
					resultBox.style.color = '#d9534f';
					resultBox.textContent = _('[FAIL - Spoof] %s -> got %s, expected %s (rule: %s)').format(domain, actual, curSpoofIp, matchedSpoofRule);
				}
			} else if (role === 'block') {
				if (status === 'OK') {
					resultBox.style.color = '#2e7d32';
					resultBox.textContent = _('[OK - Blocked] %s -> %s (matched 90DNS rule: %s)').format(domain, actual, matchedBlockRule);
				} else {
					resultBox.style.color = '#d9534f';
					resultBox.textContent = _('[FAIL - Hijacked/Bypassed] %s -> got %s, expected 127.0.0.1 (rule: %s)').format(domain, actual, matchedBlockRule);
				}
			} else {
				if (actual && actual !== 'NONE' && actual !== '127.0.0.1' && actual !== curSpoofIp) {
					resultBox.style.color = '#2e7d32';
					resultBox.textContent = _('[OK - Passthrough] %s -> %s (not in block/spoof list, resolved via upstream DNS)').format(domain, actual);
				} else {
					resultBox.style.color = '#f0ad4e';
					resultBox.textContent = _('[Notice - Non-listed] %s -> %s').format(domain, actual);
				}
			}
		}).catch(function(err) {
			resultBox.style.color = '#d9534f';
			resultBox.textContent = _('Query error: ') + (err.message || err);
		});
	},

	handleTestRedirect: function(opts, devSection, netDefaults, isFw4) {
		var self = this;
		var state = this.getCurrentFormState(opts);
		if (state.enabled !== '1' || state.mode !== 'dns_redirect') {
			return;
		}

		var curSpoofIp = (opts.spoofOpt ? opts.spoofOpt.formvalue('global') : '') || uci.get('switch2-block', 'global', 'spoof_ip') || netDefaults.spoofIp || '';
		var curFwMode = (opts.fwModeOpt ? opts.fwModeOpt.formvalue('global') : '') || uci.get('switch2-block', 'global', 'fw_mode') || 'firewall_user';

		if (this.hasUnsavedConfig(opts, devSection, netDefaults)) {
			ui.addNotification(null, E('p', _('Unsaved changes detected on this page or device list. Please click Save & Apply before running self-test!')), 'warning');
			return;
		}

		if (!curSpoofIp) {
			ui.addNotification(null, E('p', _('Spoof Helper IP is empty. Please enter an IP and click Save & Apply.')), 'error');
			return;
		}

		var spoofDomains = this.normalizeDomains(
			opts.spoofDomainOpt ? opts.spoofDomainOpt.formvalue('global') : uci.get('switch2-block', 'global', 'spoof_domain'),
			['ctest.p01.ctest.srv.nintendo.net']
		);
		var rawBlockDomains = this.normalizeDomains(
			opts.blockDomainOpt ? opts.blockDomainOpt.formvalue('global') : uci.get('switch2-block', 'global', 'block_domain'),
			[]
		);
		var blockDomains = [];
		for (var b = 0; b < rawBlockDomains.length; b++) {
			if (spoofDomains.indexOf(rawBlockDomains[b]) === -1 && blockDomains.indexOf(rawBlockDomains[b]) === -1) {
				blockDomains.push(rawBlockDomains[b]);
			}
		}

		var tasks = [];
		for (var i = 0; i < spoofDomains.length; i++) {
			tasks.push({ role: 'spoof', domain: spoofDomains[i], expected: curSpoofIp });
		}
		for (var j = 0; j < blockDomains.length; j++) {
			tasks.push({ role: 'block', domain: blockDomains[j], expected: '127.0.0.1' });
		}

		var filterAaaaUci = uci.get('dhcp', 'nintendo_dns', 'filter_aaaa');
		var ipv6Checked = (filterAaaaUci === '0' || filterAaaaUci === '1');
		var ipv6Blocked = (filterAaaaUci === '1');

		var macs = this.getConfiguredMacs();
		var fwIpv6Info = {
			state: 'checking',
			targetFile: (isFw4 && curFwMode === 'nftables_d') ? '/etc/nftables.d/99-switch2-block.nft' : '/etc/firewall.user',
			macCount: macs.length,
			kernelCount: 0,
			packetCount: 0,
			shadowed: false,
			detail: ''
		};

		var aborted = false;
		var passedCount = 0;
		var failedCount = 0;
		var completedCount = 0;
		var anomalies = [];

		var summaryEl = E('div', {
			'style': 'background:#f0f7ff; border:1px solid #cce0ff; border-radius:4px; padding:10px 12px; margin-bottom:10px; font-size:13px; line-height:1.5;'
		}, [
			E('div', { 'style': 'font-weight:bold;' }, _('Checking IPv4 DNS redirection rules and IPv6 blocking status...'))
		]);

		var logBoxEl = E('pre', {
			'style': 'background:#f5f5f5; padding:8px 10px; border:1px solid #e3e3e3; border-radius:4px; font-family:monospace; font-size:12px; line-height:1.5; max-height:320px; overflow-y:auto; white-space:pre-wrap; margin-bottom:10px;'
		}, '');

		var closeBtn = E('button', {
			'class': 'btn cbi-button-neutral',
			'click': function() {
				aborted = true;
				ui.hideModal();
			}
		}, _('Stop & Close'));

		var modalNode = ui.showModal(_('DNS Redirection Verification (IPv4 & IPv6)'), [
			summaryEl,
			logBoxEl,
			E('div', { 'class': 'right', 'style': 'margin-top: 10px;' }, [ closeBtn ])
		]);

		if (modalNode) {
			modalNode.style.maxWidth = '880px';
			modalNode.style.width = '92vw';
		}

		var buildFwIpv6Display = function() {
			if (fwIpv6Info.state === 'checking') {
				return {
					color: '#555555',
					text: _('Firewall IPv6 Block Status: Checking rules for configured MACs...')
				};
			}
			if (fwIpv6Info.state === 'no_mac') {
				return {
					color: '#d9534f',
					text: _('Firewall IPv6 Block Status: Skipped (No controlled MAC configured; IPv4 WAN access remains allowed)')
				};
			}
			if (fwIpv6Info.state === 'shadowed') {
				return {
					color: '#d9534f',
					text: _('Firewall IPv6 Block Status: Loaded in %s, but shadowed by a preceding ACCEPT rule in forward chain!').format(
						fwIpv6Info.targetFile
					)
				};
			}
			if (fwIpv6Info.state === 'active') {
				return {
					color: '#2e7d32',
					text: _('Firewall IPv6 Block Status: Active & effective for %d MAC(s) via %s (%d rule(s), %d IPv6 packet(s) dropped; IPv4 WAN allowed)').format(
						fwIpv6Info.macCount, fwIpv6Info.targetFile, fwIpv6Info.kernelCount, fwIpv6Info.packetCount
					)
				};
			}
			if (fwIpv6Info.state === 'not_loaded') {
				return {
					color: '#d9534f',
					text: _('Firewall IPv6 Block Status: Written to %s for %d MAC(s), but NOT loaded in kernel firewall!').format(
						fwIpv6Info.targetFile, fwIpv6Info.macCount
					)
				};
			}
			return {
				color: '#f0ad4e',
				text: _('Firewall IPv6 Block Status: No IPv6 block rules found in %s for %d MAC(s) (Please Save & Apply)').format(
					fwIpv6Info.targetFile, fwIpv6Info.macCount
				)
			};
		};

		var renderSummary = function(done) {
			var titleText = done
				? _('Redirection Check Completed')
				: _('Checking (%d / %d)...').format(completedCount, tasks.length);

			var statsText = _('Passed: %d | Failed/Hijacked: %d | Total: %d').format(passedCount, failedCount, tasks.length);
			var statsColor = failedCount > 0 ? '#d9534f' : '#2e7d32';

			var children = [
				E('div', { 'style': 'font-weight:bold; margin-bottom:4px;' }, titleText),
				E('div', { 'style': 'color:' + statsColor + '; font-weight:bold;' }, statsText)
			];

			if (ipv6Checked) {
				var ipv6Text = ipv6Blocked
					? _('IPv6 DNS Check: Disabled / Blocked (filter_aaaa enabled on nintendo_dns)')
					: _('IPv6 DNS Check: NOT Disabled (filter_aaaa is not enabled on nintendo_dns)');
				var ipv6Color = ipv6Blocked ? '#2e7d32' : '#d9534f';
				children.push(E('div', { 'style': 'color:' + ipv6Color + '; margin-top:4px; font-weight:bold;' }, ipv6Text));
			}

			var fwDisp = buildFwIpv6Display();
			children.push(E('div', { 'style': 'color:' + fwDisp.color + '; margin-top:4px; font-weight:bold;' }, fwDisp.text));

			if (done) {
				if (anomalies.length > 0) {
					children.push(E('div', { 'style': 'color:#d9534f; margin-top:6px; word-break:break-all;' },
						_('Abnormal / Hijacked Domains: ') + anomalies.join('; ')
					));
				} else {
					children.push(E('div', { 'style': 'color:#2e7d32; margin-top:6px;' },
						_('All IPv4 redirection rules match expected targets with no hijack detected.')
					));
				}
			}

			summaryEl.innerHTML = '';
			for (var c = 0; c < children.length; c++) {
				summaryEl.appendChild(children[c]);
			}
		};

		renderSummary(false);

		var fwPromise = self.queryRedirectFirewallIpv6Status(isFw4, curFwMode, macs).then(function(info) {
			fwIpv6Info = info;
			if (!aborted) {
				renderSummary(completedCount >= tasks.length);
			}
		});

		var step = function(idx) {
			if (aborted) return;
			if (idx >= tasks.length) {
				return fwPromise.then(function() {
					if (aborted) return;
					if (ipv6Checked) {
						logBoxEl.textContent += '\n[IPV6_DNS] ' + (ipv6Blocked
							? 'IPV6_BLOCKED=1 (IPv6 DNS disabled / filter_aaaa=1)\n'
							: 'IPV6_BLOCKED=0 (IPv6 DNS not disabled)\n');
					}
					logBoxEl.textContent += '[FIREWALL_IPV6] state=' + fwIpv6Info.state +
						' file=' + fwIpv6Info.targetFile +
						' macs=' + fwIpv6Info.macCount +
						' kernel_rules=' + fwIpv6Info.kernelCount +
						' packets=' + fwIpv6Info.packetCount +
						' shadowed=' + (fwIpv6Info.shadowed ? '1' : '0') + '\n';
					if (fwIpv6Info.detail) {
						logBoxEl.textContent += fwIpv6Info.detail + '\n';
					}
					logBoxEl.scrollTop = logBoxEl.scrollHeight;
					closeBtn.textContent = _('Close');
					renderSummary(true);
				});
			}

			var t = tasks[idx];
			return fs.exec('/usr/libexec/switch2-block/test_redirect.sh', [curSpoofIp, t.role, t.domain]).then(function(res) {
				if (aborted) return;
				completedCount++;
				var lineOut = ((res.stdout || '') + (res.stderr || '')).trim();
				var lines = lineOut.split('\n');
				var itemLine = '';
				for (var l = 0; l < lines.length; l++) {
					var tr = lines[l].trim();
					if (tr.indexOf('ITEM|') === 0) {
						itemLine = tr;
					} else if (tr.indexOf('SUMMARY|') === 0) {
						ipv6Checked = true;
						if (tr.indexOf('IPV6_BLOCKED=1') !== -1) {
							ipv6Blocked = true;
						} else if (tr.indexOf('IPV6_BLOCKED=0') !== -1) {
							ipv6Blocked = false;
						}
					}
				}
				var parts = (itemLine || lineOut).split('|');
				var status = parts[5] || 'FAIL_NO_ANSWER';
				var actual = parts[4] || 'NONE';
				var isOk = (status === 'OK');

				if (isOk) {
					passedCount++;
				} else {
					failedCount++;
					anomalies.push('%s (%s -> expected %s, got %s)'.format(t.domain, t.role, t.expected, actual));
				}

				var tagLabel = (t.role === 'spoof') ? '[SPOOF]' : '[BLOCK]';
				var mark = isOk ? '[OK]' : '[FAIL]';
				var rowText = '%s %s %s -> expected %s | got %s (%s)\n'.format(mark, tagLabel, t.domain, t.expected, actual, status);
				logBoxEl.textContent += rowText;
				logBoxEl.scrollTop = logBoxEl.scrollHeight;

				renderSummary(false);
				return step(idx + 1);
			}).catch(function(err) {
				if (aborted) return;
				completedCount++;
				failedCount++;
				anomalies.push('%s (%s -> error: %s)'.format(t.domain, t.role, err.message || err));
				logBoxEl.textContent += '[FAIL] [%s] %s -> error: %s\n'.format(t.role.toUpperCase(), t.domain, err.message || err);
				logBoxEl.scrollTop = logBoxEl.scrollHeight;
				renderSummary(false);
				return step(idx + 1);
			});
		};

		return step(0);
	},

	handleTestSpoof: function(m, opts, devSection, isFw4, netDefaults) {
		var state = this.getCurrentFormState(opts);
		if (state.enabled !== '1' || state.mode !== 'block_spoof') {
			return;
		}

		var savedWorkMode = uci.get('switch2-block', 'global', 'work_mode') || 'block_spoof';
		var savedBlockWan = uci.get('switch2-block', 'global', 'block_wan');
		if (savedBlockWan === undefined || savedBlockWan === null || savedBlockWan === '') {
			savedBlockWan = '1';
		}
		var savedLanIp = uci.get('switch2-block', 'global', 'lan_ip') || netDefaults.lanIp || '';
		var savedSpoofIp = uci.get('switch2-block', 'global', 'spoof_ip') || netDefaults.spoofIp || '';
		var savedFwMode = uci.get('switch2-block', 'global', 'fw_mode') || 'firewall_user';
		var savedDomains = this.normalizeDomains(
			uci.get('switch2-block', 'global', 'spoof_domain'),
			['ctest.p01.ctest.srv.nintendo.net']
		);

		var curWorkMode = opts.workModeOpt ? (opts.workModeOpt.formvalue('global') || savedWorkMode) : savedWorkMode;
		var curBlockWan = opts.blockWanOpt ? (opts.blockWanOpt.formvalue('global') || savedBlockWan) : savedBlockWan;
		var curLanIp = opts.lanOpt ? (opts.lanOpt.formvalue('global') || savedLanIp) : savedLanIp;
		var curSpoofIp = opts.spoofOpt ? (opts.spoofOpt.formvalue('global') || savedSpoofIp) : savedSpoofIp;
		var curFwMode = opts.fwModeOpt ? (opts.fwModeOpt.formvalue('global') || savedFwMode) : savedFwMode;
		var curDomains = this.normalizeDomains(
			opts.spoofDomainOpt ? opts.spoofDomainOpt.formvalue('global') : savedDomains,
			['ctest.p01.ctest.srv.nintendo.net']
		);

		if (this.hasUnsavedConfig(opts, devSection, netDefaults)) {
			ui.addNotification(null, E('p', _('Unsaved changes detected on this page or device list. Please click Save & Apply before running self-test!')), 'warning');
			return;
		}

		if (!curSpoofIp) {
			ui.addNotification(null, E('p', _('Spoof Helper IP is empty. Please enter an IP and click Save & Apply.')), 'error');
			return;
		}

		var devices = uci.sections('switch2-block', 'device') || [];
		var hasControlledDevice = false;
		for (var idx = 0; idx < devices.length; idx++) {
			if (devices[idx].mac) {
				hasControlledDevice = true;
				break;
			}
		}
		var hasBlockDevice = (curBlockWan === '1') && hasControlledDevice;

		ui.showModal(_('Running Connectivity Self-Test...'), [
			E('p', { 'class': 'spinning' }, _('Calling test.sh to verify DNS hijacking, uHTTPd 2-byte response, port 80 usage, and firewall rules...'))
		]);

		var effectiveFwMode = isFw4 ? curFwMode : 'firewall_user';
		var targetFwFile = (isFw4 && effectiveFwMode === 'nftables_d')
			? '/etc/nftables.d/99-switch2-block.nft'
			: '/etc/firewall.user';

		var checkFwRule = fs.read(targetFwFile).then(function(content) {
			return (content || '').indexOf('Block_Switch2_') !== -1;
		}).catch(function() {
			return false;
		});

		return Promise.all([
			fs.exec('/usr/libexec/switch2-block/test.sh', [curSpoofIp].concat(curDomains)),
			checkFwRule
		]).then(function(results) {
			var res = results[0];
			var fwRuleInFile = results[1];
			var rawOut = (res.stdout || '') + (res.stderr || '');
			var dnsOut = '', aaaaCheckOut = '', httpHeader = '', bodyLen = '0', body = '', portOwner = '', fwActiveRules = '';

			var mDns = rawOut.match(/=== DNS_RESULT ===\n([\s\S]*?)\n=== DNS_AAAA_CHECK ===/);
			var mAaaa = rawOut.match(/=== DNS_AAAA_CHECK ===\n([\s\S]*?)\n=== HTTP_HEADER ===/);
			var mHdr = rawOut.match(/=== HTTP_HEADER ===\n([\s\S]*?)\n=== HTTP_BODY_LEN ===/);
			var mLen = rawOut.match(/=== HTTP_BODY_LEN ===\n([\s\S]*?)\n=== HTTP_BODY ===/);
			var mBody = rawOut.match(/=== HTTP_BODY ===\n([\s\S]*?)\n=== HTTP_PORT_OWNER ===/);
			var mPort = rawOut.match(/=== HTTP_PORT_OWNER ===\n([\s\S]*?)\n=== FW_ACTIVE_RULES ===/);
			var mFw = rawOut.match(/=== FW_ACTIVE_RULES ===\n([\s\S]*)$/);

			if (mDns && mDns[1]) dnsOut = mDns[1].trim();
			if (mAaaa && mAaaa[1]) aaaaCheckOut = mAaaa[1].trim();
			if (mHdr && mHdr[1]) httpHeader = mHdr[1].trim();
			if (mLen && mLen[1]) bodyLen = mLen[1].trim();
			if (mBody && mBody[1]) body = mBody[1].replace(/\n$/, '');
			if (mPort && mPort[1]) portOwner = mPort[1].trim();
			if (mFw && mFw[1]) fwActiveRules = mFw[1].trim();

			var fwRuleLines = [];
			if (fwActiveRules) {
				var rawLines = fwActiveRules.split('\n');
				for (var j = 0; j < rawLines.length; j++) {
					if (rawLines[j].trim() !== '') {
						fwRuleLines.push(rawLines[j]);
					}
				}
			}
			var fwActiveCount = fwRuleLines.length;

			var dnsOk = curDomains.length > 0 && dnsOut.indexOf(curSpoofIp) !== -1;
			if (dnsOk && curDomains.length > 1) {
				for (var k = 0; k < curDomains.length; k++) {
					if (dnsOut.indexOf(curDomains[k]) === -1) {
						dnsOk = false;
						break;
					}
				}
			}

			var ipv6Blocked = aaaaCheckOut.indexOf('IPV6_BLOCKED=1') !== -1;
			var dnsStatusText;
			if (dnsOk && ipv6Blocked) {
				dnsStatusText = _('Normal (All %d domains resolved to %s), IPv6 DNS resolution blocked').format(curDomains.length, curSpoofIp);
			} else if (dnsOk && !ipv6Blocked) {
				dnsStatusText = _('Normal (All %d domains resolved to %s), but IPv6 DNS resolution is NOT blocked').format(curDomains.length, curSpoofIp);
			} else {
				dnsStatusText = _('Abnormal (Target IP not matched; check global DNS redirect or proxy hijacking)');
			}

			var httpOk = httpHeader.indexOf('200 OK') !== -1 && body === 'ok' && bodyLen === '2';

			var portStatusColor, portStatusText;
			var spoofBound = false;
			var conflictProc = '';
			if (portOwner) {
				var pLines = portOwner.split('\n');
				for (var pl = 0; pl < pLines.length; pl++) {
					var line = pLines[pl].trim();
					if (!line) continue;
					var hitsSpoof = (line.indexOf(curSpoofIp + ':80') !== -1);
					var hitsWildcard = (line.indexOf('0.0.0.0:80') !== -1 || line.indexOf('*:80') !== -1);
					if (hitsSpoof) {
						if (line.indexOf('uhttpd') !== -1) {
							spoofBound = true;
						} else {
							conflictProc = line;
						}
					} else if (hitsWildcard && line.indexOf('uhttpd') === -1) {
						conflictProc = line;
					}
				}
			}

			if (conflictProc) {
				var procName = _('Other Web Service');
				var pStart = conflictProc.indexOf('(("');
				if (pStart !== -1) {
					var pEnd = conflictProc.indexOf('"', pStart + 3);
					if (pEnd !== -1) {
						procName = conflictProc.substring(pStart + 3, pEnd);
					}
				}
				portStatusColor = '#d9534f';
				portStatusText = _('Conflict: Port 80 is globally occupied by "%s"! Please bind it only to Main LAN IP (%s:80)').format(procName, curLanIp);
			} else if (spoofBound) {
				portStatusColor = 'green';
				portStatusText = _('Normal (Exclusively bound by uHTTPd on %s:80, no port conflict)').format(curSpoofIp);
			} else {
				portStatusColor = '#d9534f';
				portStatusText = _('Abnormal: No listener detected on %s:80 (uHTTPd helper instance not running)').format(curSpoofIp);
			}

			var fwStatusColor, fwStatusText;
			if (curWorkMode === 'dns_redirect') {
				fwStatusColor = '#2e7d32';
				fwStatusText = _('DNS Redirection mode: IPv4 WAN blocking disabled; IPv6 blocked for configured MACs only');
			} else if (!hasBlockDevice) {
				fwStatusColor = 'red';
				fwStatusText = _('Skipped (Firewall WAN blocking is disabled or no controlled MAC configured)');
			} else if (fwRuleInFile && fwActiveCount > 0) {
				fwStatusColor = 'green';
				fwStatusText = _('Written to %s and active in kernel firewall (%d rules)').format(targetFwFile, fwActiveCount);
			} else if (fwRuleInFile && fwActiveCount === 0) {
				fwStatusColor = '#d9534f';
				if (isFw4 && effectiveFwMode === 'nftables_d') {
					fwStatusText = _('Written to %s, but not loaded by kernel! Please switch "fw4 Firewall Rule Mode" to "/etc/firewall.user" and Save & Apply.').format(targetFwFile);
				} else if (isFw4 && effectiveFwMode === 'firewall_user') {
					fwStatusText = _('Written to %s, but not loaded by kernel! Please switch "fw4 Firewall Rule Mode" to "/etc/nftables.d/" and Save & Apply.').format(targetFwFile);
				} else {
					fwStatusText = _('Written to %s, but not loaded by kernel! Please check if the firewall service is running properly.').format(targetFwFile);
				}
			} else {
				fwStatusColor = '#f0ad4e';
				fwStatusText = _('No blocking rules found in %s (Please ensure Save & Apply was clicked)').format(targetFwFile);
			}

			var preBaseStyle = 'background:#f5f5f5; padding:8px 10px; border:1px solid #e3e3e3; border-radius:4px; font-family:monospace; font-size:12px; line-height:1.45; white-space:pre; overflow-x:auto; overflow-y:auto; margin-bottom:10px;';

			var modalNode = ui.showModal(_('Self-Test Results'), [
				E('div', { 'style': 'margin-bottom: 6px;' }, [
					E('strong', {}, _('1. DNS Hijacking Status:')),
					E('span', { 'style': 'color:' + ((dnsOk && ipv6Blocked) ? 'green' : 'red') + '; font-weight:bold;' }, dnsStatusText)
				]),
				E('pre', { 'style': preBaseStyle + 'max-height:185px;' }, dnsOut || _('No output')),

				E('div', { 'style': 'margin-bottom: 6px;' }, [
					E('strong', {}, _('2. HTTP Spoof Status:')),
					E('span', { 'style': 'color:' + (httpOk ? 'green' : 'red') + '; font-weight:bold;' },
						httpOk ? _('Normal (Returned 200 OK with exact 2-byte body "ok")') : _('Abnormal (Unexpected status or body length; current bytes: %s)').format(bodyLen))
				]),
				E('pre', { 'style': preBaseStyle + 'max-height:165px;' },
					(httpHeader ? httpHeader + '\n\n[Body: "' + body + '" | Bytes: ' + bodyLen + ']' : rawOut || _('No output'))),

				E('div', { 'style': 'margin-bottom: 6px;' }, [
					E('strong', {}, _('3. Port 80 Usage Check:')),
					E('span', { 'style': 'color:' + portStatusColor + '; font-weight:bold;' }, portStatusText)
				]),
				E('pre', { 'style': preBaseStyle + 'max-height:80px;' },
					portOwner || _('No port 80 listener records detected')),

				E('div', { 'style': 'margin-bottom: 6px;' }, [
					E('strong', {}, _('4. Firewall Blocking Rules:')),
					E('span', { 'style': 'color:' + fwStatusColor + '; font-weight:bold;' }, fwStatusText)
				]),
				E('pre', { 'style': preBaseStyle + 'max-height:150px;' },
					fwActiveRules || _('No active Switch 2 blocking rules found in kernel firewall')),

				E('div', { 'class': 'right', 'style': 'margin-top: 12px;' }, [
					E('button', {
						'class': 'btn cbi-button-neutral',
						'click': ui.hideModal
					}, _('Close'))
				])
			]);

			if (modalNode) {
				modalNode.style.maxWidth = '860px';
				modalNode.style.width = '92vw';
			}
		}).catch(function(err) {
			ui.hideModal();
			ui.addNotification(null, E('p', _('Self-test execution failed: ') + err.message), 'error');
		});
	},

	render: function(data) {
		var self = this;
		var isFw4 = data[3];
		var netDefaults = this.detectNetworkDefaults();
		var m, s, o, enableOpt, workModeOpt, forceDhcpOpt, blockWanOpt, lanOpt, redirectDnsOpt, spoofOpt, spoofDomainOpt, blockDomainOpt, fwModeOpt, s2;
		var renderedNode = null;
		var optRefs = null;

		var refreshButtonStates = function() {
			if (!renderedNode) return;
			var st = self.getCurrentFormState(optRefs);
			self.syncWorkModeState(renderedNode, st.mode, st.enabled);
		};

		m = new form.Map('switch2-block', _('Nintendo Switch 2 Connection Spoof & Update Blocker'),
			_('Emulate Nintendo connection test responses via isolated dnsmasq and uHTTPd instances so Switch 2 / Switch 1 can pass network checks without external internet access.') + '<br/>' +
			'<strong style="color:#d9534f;">' + _('Note:') + '</strong> ' +
			_('If proxy plugins (SSR Plus+ / PassWall / OpenClash) are enabled, add the Nintendo test domain and Spoof Helper IP to the bypass whitelist to prevent traffic hijacking.'));

		s = m.section(form.NamedSection, 'global', 'global', _('Plugin & Network Configuration'));
		s.anonymous = true;

		s.tab('general', _('General & Mode Settings'));
		s.tab('domains', _('Domain Redirection Rules'));

		o = s.taboption('general', form.DummyValue, '_fw_status', _('Current Firewall Architecture'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			return isFw4
				? '<span style="color:#5cb85c; font-weight:bold;">fw4 (nftables)</span>'
				: '<span style="color:#f0ad4e; font-weight:bold;">' + _('fw3 (iptables) - Auto-uses /etc/firewall.user') + '</span>';
		};

		enableOpt = s.taboption('general', form.Flag, 'enabled', _('Enable Plugin'),
			_('Automatically configure helper interface, isolate dnsmasq/uHTTPd listeners, and apply firewall or DNS redirection rules according to the selected working mode; restores original settings cleanly when disabled.'));
		enableOpt.rmempty = false;
		enableOpt.onchange = function() {
			setTimeout(refreshButtonStates, 0);
		};

		workModeOpt = s.taboption('general', form.ListValue, 'work_mode', _('Working Mode'),
			_('Select the active working mode. Only options belonging to the currently active mode remain interactive below.'));
		workModeOpt.value('block_spoof', _('Block WAN + Spoof Connection'));
		workModeOpt.value('dns_redirect', _('DNS Redirection (90DNS Rules)'));
		workModeOpt.default = 'block_spoof';
		workModeOpt.rmempty = false;
		workModeOpt.onchange = function(ev, section_id, value) {
			var st = self.getCurrentFormState(optRefs);
			self.syncWorkModeState(renderedNode, value || st.mode, st.enabled);
		};

		forceDhcpOpt = s.taboption('general', form.Flag, 'force_dhcp', _('Enable Force DHCP'),
			_('Recommended for bypass/secondary gateway mode. Forces main_dns to handle LAN DHCP (sets dhcp.lan.force=1) so the main router will not assign wrong DNS.'));
		forceDhcpOpt.default = '0';
		forceDhcpOpt.rmempty = false;

		lanOpt = s.taboption('general', form.Value, 'lan_ip', _('Router Main LAN IP'),
			_('IP address for main dnsmasq and LuCI web management (auto-detected from LAN interface).'));
		lanOpt.datatype = 'ip4addr';
		if (netDefaults.lanIp) {
			lanOpt.default = netDefaults.lanIp;
			lanOpt.placeholder = netDefaults.lanIp;
		}
		lanOpt.rmempty = false;

		spoofOpt = s.taboption('general', form.Value, 'spoof_ip', _('Switch Spoof Helper IP'),
			_('Virtual alias IP created on br-lan. Must be in the same subnet as Main LAN IP and not identical.'));
		spoofOpt.datatype = 'ip4addr';
		if (netDefaults.spoofIp) {
			spoofOpt.default = netDefaults.spoofIp;
			spoofOpt.placeholder = netDefaults.spoofIp;
		}
		spoofOpt.rmempty = false;
		spoofOpt.validate = function(section_id, value) {
			var lanVal = lanOpt.formvalue(section_id);
			if (lanVal && value === lanVal) {
				return _('Spoof Helper IP cannot be identical to Router Main LAN IP!');
			}
			if (lanVal && value) {
				var p1 = lanVal.split('.').slice(0, 3).join('.');
				var p2 = value.split('.').slice(0, 3).join('.');
				if (p1 !== p2) {
					return _('Spoof Helper IP must be in the same /24 subnet as Main LAN IP (e.g., %s.254)!').format(p1);
				}
			}
			return true;
		};

		if (isFw4) {
			fwModeOpt = s.taboption('general', form.ListValue, 'fw_mode', _('fw4 Firewall Rule Mode'),
				_('[Common Firewall Rules] Official OpenWrt 22.03+ recommends Native Rule Directory; custom firmware like LEDE recommends Custom Rules File.'));
			fwModeOpt.value('nftables_d', _('Write to /etc/nftables.d/ native directory (Official OpenWrt)'));
			fwModeOpt.value('firewall_user', _('Write to /etc/firewall.user custom script (Recommended for LEDE)'));
			fwModeOpt.default = 'firewall_user';
			fwModeOpt.rmempty = false;
		}

		o = s.taboption('general', form.DummyValue, '_mode1_header', _('Mode 1: Block WAN + Spoof Connection'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			return '<div id="sw2-mode-block-spoof-box" style="padding:8px 12px; background:#f8fafc; border-left:4px solid #2b6cb0; border-radius:4px; line-height:1.5;">' +
				'<strong>' + _('Mode 1 Active Scope:') + '</strong> ' +
				_('Spoof test domains resolve to Spoof Helper IP while firewall rules block WAN forwarding and IPv6 access for controlled devices when WAN blocking is enabled.') +
				'</div>';
		};

		blockWanOpt = s.taboption('general', form.Flag, 'block_wan', _('Block WAN via Firewall'),
			_('[Block WAN + Spoof Connection] Inject firewall rules to block IPv6 ICMPv6 and all IPv4/IPv6 WAN forwarding for controlled MAC addresses to prevent hardcoded IP leaks.'));
		blockWanOpt.default = '1';
		blockWanOpt.rmempty = false;

		o = s.taboption('general', form.Button, '_test_btn', _('Service Connectivity Self-Test'),
			_('[Block WAN + Spoof Connection] Enabled only when plugin is active and Working Mode is "Block WAN + Spoof Connection".'));
		o.inputtitle = _('Run Connectivity Self-Test');
		o.inputstyle = 'apply';
		o.onclick = L.bind(function() {
			return this.handleTestSpoof(m, optRefs, s2, isFw4, netDefaults);
		}, this);

		o = s.taboption('general', form.DummyValue, '_mode2_header', _('Mode 2: DNS Redirection (90DNS Rules)'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			return '<div id="sw2-mode-dns-redirect-box" style="padding:8px 12px; background:#f6fbf7; border-left:4px solid #2e7d32; border-radius:4px; line-height:1.5;">' +
				'<strong>' + _('Mode 2 Active Scope:') + '</strong> ' +
				_('Spoof test domains redirect to Spoof Helper IP, Nintendo 90DNS block domains redirect to 127.0.0.1 (IPv4), IPv6 DNS stays blocked, and firewall WAN blocking is disabled so non-Nintendo internet traffic works normally. Edit domain lists in the "Domain Redirection Rules" tab.') +
				'</div>';
		};

		redirectDnsOpt = s.taboption('general', form.Value, 'redirect_dns', _('DNS Redirection Upstream DNS'),
			_('[DNS Redirection] Upstream DNS server IP for non-redirected domains (defaults to Router Main LAN IP; can be customized).'));
		redirectDnsOpt.datatype = 'ip4addr';
		if (netDefaults.lanIp) {
			redirectDnsOpt.default = netDefaults.lanIp;
			redirectDnsOpt.placeholder = netDefaults.lanIp;
		}
		redirectDnsOpt.rmempty = true;

		o = s.taboption('general', form.Button, '_test_redirect_btn', _('DNS Redirection Verification'),
			_('[DNS Redirection] Enabled only when plugin is active and Working Mode is "DNS Redirection (90DNS Rules)".'));
		o.inputtitle = _('Verify DNS Redirection');
		o.inputstyle = 'action';
		o.onclick = L.bind(function() {
			return this.handleTestRedirect(optRefs, s2, netDefaults, isFw4);
		}, this);

		o = s.taboption('general', form.DummyValue, '_custom_domain_test', _('Single Domain Resolution Test'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			return '<div style="display:flex; flex-wrap:wrap; align-items:center; gap:8px;">' +
				'<input type="text" id="sw2-custom-domain-input" class="cbi-input-text" style="width:280px; max-width:100%;" placeholder="eg. github.com" />' +
				'<button type="button" id="sw2-custom-domain-btn" class="btn cbi-button cbi-button-action">' + _('Test Domain') + '</button>' +
				'</div>' +
				'<div id="sw2-custom-domain-result" style="margin-top:6px; font-family:monospace; font-size:12px; color:#555555;">' +
				_('Enter a domain and click Test Domain to verify how nintendo_dns resolves it (Spoof / 90DNS Block / Upstream Passthrough).') +
				'</div>';
		};

		spoofDomainOpt = s.taboption('domains', form.DynamicList, 'spoof_domain', _('Spoof / Connectivity Test Domains (-> Spoof Helper IP)'),
			_('Used in both modes: redirected to Spoof Helper IP so Switch 2 / Switch 1 passes connection checks (e.g., ctest.p01.ctest.srv.nintendo.net, ctest.cdn.nintendo.net).'));
		spoofDomainOpt.datatype = 'hostname';
		spoofDomainOpt.default = ['ctest.p01.ctest.srv.nintendo.net'];
		spoofDomainOpt.placeholder = 'ctest.p01.ctest.srv.nintendo.net';
		spoofDomainOpt.rmempty = false;

		blockDomainOpt = s.taboption('domains', form.DynamicList, 'block_domain', _('90DNS Block Domains (-> 127.0.0.1, IPv4)'),
			_('Active in "DNS Redirection (90DNS Rules)" mode: pre-populated with Nintendo 90DNS block domains and specified AWS upload hosts; you can add or remove entries here.'));
		blockDomainOpt.datatype = 'hostname';
		blockDomainOpt.placeholder = 'nintendo.net';
		blockDomainOpt.rmempty = true;

		optRefs = {
			enableOpt: enableOpt,
			workModeOpt: workModeOpt,
			forceDhcpOpt: forceDhcpOpt,
			blockWanOpt: blockWanOpt,
			lanOpt: lanOpt,
			redirectDnsOpt: redirectDnsOpt,
			spoofOpt: spoofOpt,
			spoofDomainOpt: spoofDomainOpt,
			blockDomainOpt: blockDomainOpt,
			fwModeOpt: fwModeOpt
		};

		s2 = m.section(form.GridSection, 'device', _('Controlled Devices (MAC-based DNS Isolation)'),
			_('Listed devices set to Automatic (DHCP) will receive the dedicated spoof DNS. If this list is left empty while enabled, the plugin runs in Manual DNS Mode: you must manually set a static IP and use the Spoof Helper IP as DNS on your Switch.'));
		s2.addremove = true;
		s2.anonymous = true;

		o = s2.option(form.Value, 'name', _('Device Name'));
		o.placeholder = 'Switch2';
		o.rmempty = false;

		var macOpt = s2.option(form.Value, 'mac', _('MAC Address'));
		macOpt.datatype = 'macaddr';
		macOpt.placeholder = '11:22:33:44:55:66';
		macOpt.rmempty = false;

		o = s2.option(form.Value, 'ip', _('Static IP (Optional)'),
			_('Leave blank for dynamic DHCP assignment with dedicated spoof DNS.'));
		o.datatype = 'ip4addr';
		o.placeholder = netDefaults.prefix ? _('Auto-assign (e.g., %s.x)').format(netDefaults.prefix) : _('Auto-assign');
		o.rmempty = true;
		o.validate = function(section_id, value) {
			if (!value) return true;
			var lanVal = lanOpt.formvalue('global');
			var spoofVal = spoofOpt.formvalue('global');
			if (value === lanVal || value === spoofVal) {
				return _('Static IP cannot be identical to Main LAN IP or Spoof Helper IP!');
			}
			if (lanVal) {
				var p1 = lanVal.split('.').slice(0, 3).join('.');
				var p2 = value.split('.').slice(0, 3).join('.');
				if (p1 !== p2) {
					return _('Static IP must be in the same subnet as Main LAN IP (%s.x)!').format(p1);
				}
			}
			return true;
		};

		var origSaveApply = this.handleSaveApply;
		this.handleSaveApply = function(ev, mode) {
			var curEnabled = enableOpt.formvalue('global');
			var curSpoofIp = String(spoofOpt.formvalue('global') || '').trim();

			if (curEnabled === '1') {
				var devSections = s2.cfgsections ? s2.cfgsections() : [];
				var hasDefaultMac = false;
				var validCount = 0;

				for (var i = 0; i < devSections.length; i++) {
					var sid = devSections[i];
					var valMac = macOpt.formvalue(sid);
					if (valMac === undefined || valMac === null) {
						var secObj = uci.get('switch2-block', sid);
						valMac = secObj ? secObj.mac : '';
					}
					var cleanMac = String(valMac || '').trim().toUpperCase();
					if (cleanMac === '11:22:33:44:55:66') {
						hasDefaultMac = true;
						break;
					}
					if (cleanMac !== '') {
						validCount++;
					}
				}

				if (hasDefaultMac) {
					ui.showModal(_('Configuration Error'), [
						E('p', { 'style': 'font-weight:bold; font-size:14px; line-height:1.6;' },
							_('Default example MAC (11:22:33:44:55:66) is still in the device list! Please replace it with your real Switch MAC address before saving.')
						),
						E('div', { 'class': 'right', 'style': 'margin-top: 15px;' }, [
							E('button', {
								'class': 'btn cbi-button-negative important',
								'click': ui.hideModal
							}, _('Close'))
						])
					]);
					return Promise.reject(new Error('Default example MAC not allowed'));
				}

				if (validCount === 0) {
					return new Promise(function(resolve, reject) {
						ui.showModal(_('Manual DNS Mode Notice'), [
							E('p', { 'style': 'font-size:14px; line-height:1.6;' },
								_('No MAC address configured. Running in Manual DNS Mode: please manually assign a static IP on your Switch and set its DNS to %s. Note that firewall-level WAN blocking is inactive without a MAC address.').format(curSpoofIp || 'Spoof Helper IP')
							),
							E('div', { 'class': 'right', 'style': 'margin-top: 15px;' }, [
								E('button', {
									'class': 'btn cbi-button-neutral',
									'style': 'margin-right: 8px;',
									'click': function() {
										ui.hideModal();
										reject(new Error('User cancelled manual DNS mode save'));
									}
								}, _('Cancel')),
								E('button', {
									'class': 'btn cbi-button-action important',
									'click': function() {
										ui.hideModal();
										resolve(origSaveApply.call(self, ev, mode));
									}
								}, _('Confirm & Save'))
							])
						]);
					});
				}
			}
			return origSaveApply.call(self, ev, mode);
		};

		return m.render().then(function(node) {
			renderedNode = node;
			var initialMode = uci.get('switch2-block', 'global', 'work_mode') || 'block_spoof';
			var initialEnabled = uci.get('switch2-block', 'global', 'enabled') || '0';

			var customInput = node.querySelector('#sw2-custom-domain-input');
			var customBtn = node.querySelector('#sw2-custom-domain-btn');
			var customRes = node.querySelector('#sw2-custom-domain-result');

			if (customInput) {
				var rememberedDomain = self.loadRememberedTestDomain();
				if (rememberedDomain) {
					customInput.value = rememberedDomain;
				}
				customInput.addEventListener('change', function() {
					self.saveRememberedTestDomain(customInput.value);
				});
				customInput.addEventListener('keydown', function(ev) {
					if (ev && ev.key === 'Enter') {
						ev.preventDefault();
						self.runCustomDomainTest(optRefs, s2, netDefaults, customInput, customRes);
					}
				});
			}

			if (customBtn) {
				customBtn.addEventListener('click', function() {
					self.runCustomDomainTest(optRefs, s2, netDefaults, customInput, customRes);
				});
			}

			self.syncWorkModeState(node, initialMode, initialEnabled);

			node.addEventListener('change', function() {
				setTimeout(refreshButtonStates, 0);
			});

			return node;
		});
	}
});
