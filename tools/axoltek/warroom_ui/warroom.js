// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
//
// Axoltek war room client (Milestone 3, contract 3.8 / 5.5). One file for both surfaces:
//   - desktop: the war-room drawer of the GUI (fetch streaming with X-Axoltek-Token and its own Last-Event-ID);
//   - phone:   /v1/warroom/<token> served by the alert service (EventSource, device cookie, form POSTs + csrf).
// Rules: every piece of server text is placed with textContent (never innerHTML / insertAdjacentHTML /
// document.write), icons are built with createElementNS, no inline styles or handlers are created, and the only
// global is window.AxoltekWarroom = {start(rootEl, opts)}.
(function () {
  'use strict';

  var SVG_NS = 'http://www.w3.org/2000/svg';
  var INC_RE = /^INC-\d{8}-[0-9A-F]{8}$/;
  var CARD_RE = /^WC-[0-9a-f]{8}$/;
  var KEY_RE = /^[A-Za-z0-9_.-]{1,120}$/;
  var TERMINAL_BYE = { device_revoked: 1, link_revoked: 1, incident_closed: 1, expired: 1, stop: 1, thread_damaged: 1 };
  var REFRESH_KINDS = { card: 1, card_enriched: 1, approval_recorded: 1, decline_recorded: 1, seal: 1, escalation: 1,
    run: 1, plan_proposed: 1, plan_refused: 1, detection: 1, detection_update: 1, incident_closed: 1, watch_alert: 1 };
  var MAX_NOTE = 1000;
  var MAX_QUESTION = 500;
  var MAX_LOG_ITEMS = 2000;
  var RECONNECT_MS = 3000;
  var COUNTDOWN_TICK_MS = 15000;

  // Icon paths (24x24 viewBox, stroke icons). Built with createElementNS only.
  var ICONS = {
    alert: ['M12 3 2 21h20L12 3z', 'M12 10v5', 'M12 18v.01'],
    shield: ['M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6l-8-3z'],
    chat: ['M4 5h16v11H8l-4 4V5z'],
    clock: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', 'M12 7v5l3 2'],
    check: ['M5 12l5 5 9-10'],
    stop: ['M6 6l12 12', 'M18 6 6 18'],
    person: ['M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', 'M4 21c1-4 4-6 8-6s7 2 8 6'],
    spark: ['M12 3v4', 'M12 17v4', 'M3 12h4', 'M17 12h4', 'M6 6l2.5 2.5', 'M15.5 15.5 18 18', 'M18 6l-2.5 2.5',
      'M8.5 15.5 6 18'],
    lock: ['M6 11h12v10H6z', 'M8 11V7a4 4 0 0 1 8 0v4'],
    list: ['M8 6h12', 'M8 12h12', 'M8 18h12', 'M4 6h.01', 'M4 12h.01', 'M4 18h.01']
  };

  function icon(name) {
    var svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    svg.setAttribute('class', 'wr-icon');
    var paths = ICONS[name] || ICONS.alert;
    for (var i = 0; i < paths.length; i++) {
      var p = document.createElementNS(SVG_NS, 'path');
      p.setAttribute('d', paths[i]);
      svg.appendChild(p);
    }
    return svg;
  }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) { node.removeChild(node.firstChild); }
  }

  function str(value, limit) {
    if (value === null || value === undefined) { return ''; }
    var s = typeof value === 'string' ? value : String(value);
    return limit && s.length > limit ? s.slice(0, limit) : s;
  }

  function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

  function arr(v) { return Array.isArray(v) ? v : []; }

  // --------------------------------------------------------------------------------------------------------------
  // Strings: {name} placeholders are replaced from an own-property params object; nothing else is interpreted.
  function makeT(strings) {
    var table = isObj(strings) ? strings : {};
    function t(key, params) {
      var template = (typeof key === 'string' && Object.prototype.hasOwnProperty.call(table, key) &&
        typeof table[key] === 'string') ? table[key] : null;
      if (template === null) {
        return typeof key === 'string' ? key : '';
      }
      if (!params) { return template; }
      return template.replace(/\{([a-z_]{1,40})\}/g, function (whole, name) {
        if (Object.prototype.hasOwnProperty.call(params, name) && params[name] !== null &&
          params[name] !== undefined) {
          return str(params[name], 400);
        }
        return whole;
      });
    }
    t.has = function (key) {
      return typeof key === 'string' && Object.prototype.hasOwnProperty.call(table, key) &&
        typeof table[key] === 'string';
    };
    return t;
  }

  function readPageStrings() {
    var node = document.getElementById('wr-i18n');
    if (!node) { return {}; }
    try {
      var parsed = JSON.parse(node.textContent || '{}');
      return isObj(parsed) ? parsed : {};
    } catch (e) {
      return {};
    }
  }

  // --------------------------------------------------------------------------------------------------------------
  // SSE parsing (desktop fetch stream). Returns {frames, rest}; a frame is {id, event, data, comment}.
  function parseSse(buffer) {
    var frames = [];
    var text = buffer.replace(/\r\n/g, '\n');
    var idx;
    while ((idx = text.indexOf('\n\n')) >= 0) {
      var block = text.slice(0, idx);
      text = text.slice(idx + 2);
      var frame = { id: null, event: 'message', data: '', comment: null, retry: null };
      var dataLines = [];
      var lines = block.split('\n');
      for (var i = 0; i < lines.length; i++) {
        var line = lines[i];
        if (line === '') { continue; }
        if (line.charAt(0) === ':') { frame.comment = line.slice(1).trim(); continue; }
        var colon = line.indexOf(':');
        var field = colon < 0 ? line : line.slice(0, colon);
        var value = colon < 0 ? '' : line.slice(colon + 1);
        if (value.charAt(0) === ' ') { value = value.slice(1); }
        if (field === 'id') { frame.id = value; }
        else if (field === 'event') { frame.event = value; }
        else if (field === 'data') { dataLines.push(value); }
        else if (field === 'retry') { frame.retry = parseInt(value, 10); }
      }
      frame.data = dataLines.join('\n');
      frames.push(frame);
    }
    return { frames: frames, rest: text };
  }

  function parseJson(text) {
    try {
      var v = JSON.parse(text);
      return isObj(v) ? v : null;
    } catch (e) {
      return null;
    }
  }

  function minutesBetween(fromIso, nowMs) {
    var from = Date.parse(fromIso);
    if (!isFinite(from)) { return null; }
    return Math.max(0, Math.floor((nowMs - from) / 60000));
  }

  // --------------------------------------------------------------------------------------------------------------
  function WarRoom(root, opts) {
    this.root = root;
    this.opts = opts;
    this.surface = opts.surface === 'phone' ? 'phone' : 'desktop';
    this.basePath = opts.basePath;
    this.incidentId = opts.incidentId || null;
    this.eng = typeof opts.eng === 'string' ? opts.eng : '';
    this.lang = typeof opts.lang === 'string' && /^[A-Za-z-]{2,12}$/.test(opts.lang) ? opts.lang :
      (document.documentElement.getAttribute('lang') || 'en');
    this.t = makeT(opts.strings || readPageStrings());
    this.lastSeq = 0;
    this.seen = {};
    this.findingClass = {};
    this.enriched = {};          // card_id -> {version, lang, fields}
    this.showOriginal = {};      // card_id -> bool
    this.enrichAsked = {};
    this.state = null;
    this.serverOffset = 0;
    this.stopped = false;
    this.streamCtl = null;
    this.es = null;
    this.reconnectTimer = null;
    this.refreshTimer = null;
    this.tickTimer = null;
    this.hadError = false;
    this.terminal = false;
    this.cardNodes = {};
  }

  WarRoom.prototype.url = function (leaf, query) {
    var base = this.basePath;
    var path = this.surface === 'phone' ? base + '/' + leaf : base + '/' + this.incidentId + '/' + leaf;
    var parts = [];
    if (this.surface === 'desktop' && this.eng) { parts.push('eng=' + encodeURIComponent(this.eng)); }
    if (query) {
      for (var k in query) {
        if (Object.prototype.hasOwnProperty.call(query, k)) {
          parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(query[k]));
        }
      }
    }
    return parts.length ? path + '?' + parts.join('&') : path;
  };

  WarRoom.prototype.headers = function (extra) {
    var h = { 'Accept': 'application/json' };
    if (this.surface === 'desktop' && this.opts.sessionToken) { h['X-Axoltek-Token'] = this.opts.sessionToken; }
    if (extra) { for (var k in extra) { if (Object.prototype.hasOwnProperty.call(extra, k)) { h[k] = extra[k]; } } }
    return h;
  };

  WarRoom.prototype.getJson = function (leaf, query) {
    return fetch(this.url(leaf, query), {
      method: 'GET', headers: this.headers(), credentials: 'same-origin', cache: 'no-store', redirect: 'error'
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (body) {
        if (!isObj(body)) { body = {}; }
        body.httpStatus = res.status;
        return body;
      });
    });
  };

  // Desktop posts JSON; the phone posts a form with the csrf value (contract 3.5).
  WarRoom.prototype.post = function (leaf, fields) {
    var init;
    if (this.surface === 'phone') {
      var form = new URLSearchParams();
      form.set('csrf', this.opts.csrf || '');
      for (var k in fields) {
        if (Object.prototype.hasOwnProperty.call(fields, k) && fields[k] !== undefined && fields[k] !== null) {
          form.set(k, String(fields[k]));
        }
      }
      init = { method: 'POST', body: form.toString(), credentials: 'same-origin', cache: 'no-store',
        redirect: 'error', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' } };
    } else {
      var body = { engagementDir: this.eng };
      for (var j in fields) { if (Object.prototype.hasOwnProperty.call(fields, j)) { body[j] = fields[j]; } }
      init = { method: 'POST', body: JSON.stringify(body), credentials: 'same-origin', cache: 'no-store',
        redirect: 'error', headers: this.headers({ 'Content-Type': 'application/json' }) };
    }
    return fetch(this.url(leaf), init).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (b) {
        if (!isObj(b)) { b = {}; }
        b.httpStatus = res.status;
        return b;
      });
    }, function () { return { ok: false, error: 'io_error', httpStatus: 0 }; });
  };

  WarRoom.prototype.errorText = function (body) {
    var key = body && typeof body.error_key === 'string' && KEY_RE.test(body.error_key) ? body.error_key :
      (body && typeof body.error === 'string' && KEY_RE.test(body.error) ? 'wr.api.' + body.error : 'wr.api.io_error');
    return this.t.has(key) ? this.t(key) : this.t('wr.api.io_error');
  };

  WarRoom.prototype.person = function () {
    if (typeof this.opts.getPerson === 'function') {
      try { return str(this.opts.getPerson(), 120).trim(); } catch (e) { return ''; }
    }
    return this.nameInput ? this.nameInput.value.trim() : '';
  };

  // --------------------------------------------------------------------------------------------------------------
  // Layout
  WarRoom.prototype.build = function () {
    var t = this.t;
    var root = this.root;
    clear(root);
    var app = el('div', 'wr-app');
    app.setAttribute('data-surface', this.surface);
    app.setAttribute('data-tab', 'now');
    this.app = app;

    // Status bar: incident, seal, countdown (sticky on phones).
    var status = el('header', 'wr-status');
    var title = el('h2', 'wr-status-title');
    title.appendChild(icon('shield'));
    title.appendChild(el('span', 'wr-status-name', t('wr.ui.title')));
    this.incLabel = el('span', 'wr-status-inc', '');
    title.appendChild(this.incLabel);
    status.appendChild(title);
    this.liveChip = el('span', 'wr-chip wr-chip-live', t('wr.ui.live'));
    this.liveChip.setAttribute('role', 'status');
    status.appendChild(this.liveChip);
    this.sealLine = el('p', 'wr-status-seal', '');
    status.appendChild(this.sealLine);
    this.banner = el('p', 'wr-banner');
    this.banner.setAttribute('role', 'alert');
    this.banner.hidden = true;
    status.appendChild(this.banner);
    app.appendChild(status);

    // Tabs (shown only on small screens by CSS; harmless elsewhere).
    var tabs = el('nav', 'wr-tabs');
    tabs.setAttribute('aria-label', t('wr.ui.title'));
    var tabList = el('div', 'wr-tablist');
    tabList.setAttribute('role', 'tablist');
    this.tabButtons = {};
    var defs = [['now', 'wr.ui.tab_now', 'alert'], ['talk', 'wr.ui.tab_talk', 'chat'],
      ['timeline', 'wr.ui.tab_timeline', 'list']];
    var self = this;
    defs.forEach(function (d) {
      var b = el('button', 'wr-tab');
      b.type = 'button';
      b.setAttribute('role', 'tab');
      b.setAttribute('id', 'wr-tab-' + d[0]);
      b.setAttribute('aria-controls', 'wr-pane-' + (d[0] === 'now' ? 'cards' : d[0]));
      b.setAttribute('aria-selected', d[0] === 'now' ? 'true' : 'false');
      b.appendChild(icon(d[2]));
      b.appendChild(el('span', 'wr-tab-label', t(d[1])));
      b.addEventListener('click', function () { self.selectTab(d[0]); });
      self.tabButtons[d[0]] = b;
      tabList.appendChild(b);
    });
    tabs.appendChild(tabList);

    var panes = el('div', 'wr-panes');

    // Pane: signals and assets.
    var signals = el('section', 'wr-pane wr-pane-signals');
    signals.id = 'wr-pane-signals';
    signals.setAttribute('aria-labelledby', 'wr-h-signals');
    var hs = el('h3', 'wr-pane-title', t('wr.ui.pane_signals'));
    hs.id = 'wr-h-signals';
    signals.appendChild(hs);
    this.signalsList = el('ul', 'wr-signals');
    signals.appendChild(this.signalsList);
    this.assetsBox = el('div', 'wr-assets');
    signals.appendChild(this.assetsBox);
    this.injectionChip = el('p', 'wr-chip wr-chip-warn', t('wr.ui.injection_chip'));
    this.injectionChip.hidden = true;
    signals.appendChild(this.injectionChip);

    // Pane: timeline (the live thread).
    var timeline = el('section', 'wr-pane wr-pane-timeline');
    timeline.id = 'wr-pane-timeline';
    timeline.setAttribute('aria-labelledby', 'wr-h-timeline');
    var ht = el('h3', 'wr-pane-title', t('wr.ui.tab_timeline'));
    ht.id = 'wr-h-timeline';
    timeline.appendChild(ht);
    this.log = el('ol', 'wr-log');
    this.log.setAttribute('role', 'log');
    this.log.setAttribute('aria-live', 'polite');
    this.log.setAttribute('aria-relevant', 'additions');
    this.log.setAttribute('aria-labelledby', 'wr-h-timeline');
    this.logEmpty = el('li', 'wr-log-empty', t('wr.ui.timeline_empty'));
    this.log.appendChild(this.logEmpty);
    timeline.appendChild(this.log);

    // Pane: talk (notes + AI questions).
    var talk = el('section', 'wr-pane wr-pane-talk');
    talk.id = 'wr-pane-talk';
    talk.setAttribute('aria-labelledby', 'wr-h-talk');
    var hk = el('h3', 'wr-pane-title', t('wr.ui.pane_talk'));
    hk.id = 'wr-h-talk';
    talk.appendChild(hk);
    talk.appendChild(this.buildTalk());

    // Pane: decision cards.
    var cards = el('section', 'wr-pane wr-pane-cards');
    cards.id = 'wr-pane-cards';
    cards.setAttribute('aria-labelledby', 'wr-h-cards');
    var hc = el('h3', 'wr-pane-title', t('wr.ui.pane_cards'));
    hc.id = 'wr-h-cards';
    cards.appendChild(hc);
    if (this.surface === 'phone') {
      cards.appendChild(el('p', 'wr-hint', t('wr.ui.phone_second_only')));
    }
    this.cardsBox = el('div', 'wr-cards');
    cards.appendChild(this.cardsBox);
    this.participants = el('div', 'wr-participants');
    cards.appendChild(this.participants);
    if (this.surface === 'desktop') {
      cards.appendChild(this.buildDesktopTools());
    }

    panes.appendChild(signals);
    panes.appendChild(timeline);
    panes.appendChild(talk);
    panes.appendChild(cards);
    app.appendChild(panes);
    app.appendChild(tabs);
    root.appendChild(app);
  };

  WarRoom.prototype.selectTab = function (name) {
    this.app.setAttribute('data-tab', name);
    for (var k in this.tabButtons) {
      if (Object.prototype.hasOwnProperty.call(this.tabButtons, k)) {
        this.tabButtons[k].setAttribute('aria-selected', k === name ? 'true' : 'false');
      }
    }
  };

  WarRoom.prototype.labelled = function (labelText, control) {
    var wrap = el('label', 'wr-field');
    wrap.appendChild(el('span', 'wr-field-label', labelText));
    wrap.appendChild(control);
    return wrap;
  };

  WarRoom.prototype.button = function (text, cls, iconName) {
    var b = el('button', 'wr-btn' + (cls ? ' ' + cls : ''));
    b.type = 'button';
    if (iconName) { b.appendChild(icon(iconName)); }
    b.appendChild(el('span', 'wr-btn-label', text));
    return b;
  };

  WarRoom.prototype.buildTalk = function () {
    var t = this.t;
    var self = this;
    var box = el('div', 'wr-talk');
    if (this.surface === 'desktop' && typeof this.opts.getPerson !== 'function') {
      this.nameInput = el('input', 'wr-input');
      this.nameInput.type = 'text';
      this.nameInput.autocomplete = 'name';
      this.nameInput.maxLength = 120;
      box.appendChild(this.labelled(t('wr.ui.typed_name'), this.nameInput));
    }
    // Note form.
    var noteForm = el('form', 'wr-form');
    noteForm.setAttribute('novalidate', 'novalidate');
    var note = el('textarea', 'wr-input wr-textarea');
    note.maxLength = MAX_NOTE;
    note.rows = 3;
    note.placeholder = t('wr.ui.note_placeholder');
    noteForm.appendChild(this.labelled(t('wr.ui.note_send'), note));
    noteForm.appendChild(el('p', 'wr-hint', t('wr.ui.note_limit', { count: MAX_NOTE })));
    var noteBtn = this.button(t('wr.ui.note_send'), 'wr-btn-secondary', 'chat');
    noteBtn.type = 'submit';
    noteForm.appendChild(noteBtn);
    var noteMsg = el('p', 'wr-msg');
    noteMsg.setAttribute('role', 'status');
    noteForm.appendChild(noteMsg);
    noteForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      self.sendNote(note.value, noteMsg, function () { note.value = ''; });
    });
    box.appendChild(noteForm);
    // Ask form.
    var askForm = el('form', 'wr-form wr-ask');
    askForm.setAttribute('novalidate', 'novalidate');
    var q = el('textarea', 'wr-input wr-textarea');
    q.maxLength = MAX_QUESTION;
    q.rows = 2;
    q.placeholder = t('wr.ui.ask_placeholder');
    askForm.appendChild(this.labelled(t('wr.ai.title'), q));
    var askBtn = this.button(t('wr.ui.ask_send'), 'wr-btn-secondary', 'spark');
    askBtn.type = 'submit';
    askForm.appendChild(askBtn);
    var askMsg = el('p', 'wr-msg');
    askMsg.setAttribute('role', 'status');
    askForm.appendChild(askMsg);
    askForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      self.sendQuestion(q.value, askMsg, function () { q.value = ''; });
    });
    box.appendChild(askForm);
    this.talkForms = [noteForm, askForm];
    return box;
  };

  WarRoom.prototype.buildDesktopTools = function () {
    var t = this.t;
    var self = this;
    var box = el('div', 'wr-tools');
    var aiBtn = this.button(t('wr.ui.what_ai_saw'), 'wr-btn-secondary', 'spark');
    var aiBox = el('div', 'wr-ai-context');
    aiBox.hidden = true;
    aiBtn.addEventListener('click', function () {
      if (!aiBox.hidden) { aiBox.hidden = true; return; }
      self.getJson('ai-context').then(function (body) {
        self.renderAiContext(aiBox, body);
        aiBox.hidden = false;
      }, function () { aiBox.hidden = true; });
    });
    box.appendChild(aiBtn);
    box.appendChild(aiBox);
    return box;
  };

  WarRoom.prototype.renderAiContext = function (box, body) {
    var t = this.t;
    clear(box);
    if (!body || body.ok === false) {
      box.appendChild(el('p', 'wr-msg wr-msg-error', this.errorText(body)));
      return;
    }
    box.appendChild(el('h4', 'wr-sub', t('wr.ui.ai_facts')));
    var pre = el('pre', 'wr-pre');
    try { pre.textContent = JSON.stringify(body.facts || {}, null, 2); } catch (e) { pre.textContent = ''; }
    box.appendChild(pre);
    box.appendChild(el('h4', 'wr-sub', t('wr.ui.ai_excerpts')));
    var ul = el('ul', 'wr-excerpts');
    arr(body.excerpts).forEach(function (x) {
      if (!isObj(x)) { return; }
      var li = el('li', 'wr-excerpt');
      li.appendChild(el('span', 'wr-mono', str(x.source_id, 80)));
      if (x.withheld) {
        li.appendChild(el('span', 'wr-chip wr-chip-warn', t('wr.ui.withheld')));
      } else {
        li.appendChild(el('span', 'wr-excerpt-text', str(x.text, 2000)));
      }
      ul.appendChild(li);
    });
    box.appendChild(ul);
  };

  // --------------------------------------------------------------------------------------------------------------
  // Talk actions
  WarRoom.prototype.sendNote = function (text, msgNode, done) {
    var t = this.t;
    var value = str(text).trim();
    msgNode.className = 'wr-msg';
    if (!value) { msgNode.textContent = t('wr.api.empty'); return; }
    if (value.length > MAX_NOTE) { msgNode.textContent = t('wr.api.too_long'); return; }
    var fields = { text: value };
    if (this.surface === 'desktop') {
      var who = this.person();
      if (!who) { msgNode.textContent = t('wr.api.not_real_name'); return; }
      fields.by = who;
    }
    var self = this;
    this.post('note', fields).then(function (body) {
      if (body && body.ok) { msgNode.textContent = ''; if (done) { done(); } }
      else { msgNode.className = 'wr-msg wr-msg-error'; msgNode.textContent = self.errorText(body); }
    });
  };

  WarRoom.prototype.sendQuestion = function (text, msgNode, done) {
    var t = this.t;
    var value = str(text).trim();
    msgNode.className = 'wr-msg';
    if (!value) { msgNode.textContent = t('wr.api.empty'); return; }
    if (value.length > MAX_QUESTION) { msgNode.textContent = t('wr.api.too_long'); return; }
    var fields = { question: value, lang: this.lang };
    if (this.surface === 'desktop') {
      var who = this.person();
      if (!who) { msgNode.textContent = t('wr.api.not_real_name'); return; }
      fields.by = who;
    }
    var self = this;
    this.post('ask', fields).then(function (body) {
      if (body && body.ok) { msgNode.textContent = t('wr.ui.ask_pending'); if (done) { done(); } }
      else { msgNode.className = 'wr-msg wr-msg-error'; msgNode.textContent = self.errorText(body); }
    });
  };

  // --------------------------------------------------------------------------------------------------------------
  // State (cards, seal, assets)
  WarRoom.prototype.loadState = function () {
    var self = this;
    return this.getJson('state', { lang: this.lang }).then(function (body) {
      if (!body || body.ok === false) {
        self.showBanner(self.errorText(body), true);
        return;
      }
      self.applyState(body);
    }, function () { /* the stream reports connection problems */ });
  };

  WarRoom.prototype.scheduleRefresh = function () {
    var self = this;
    if (this.refreshTimer || this.stopped) { return; }
    this.refreshTimer = setTimeout(function () {
      self.refreshTimer = null;
      if (!self.stopped) { self.loadState(); }
    }, 400);
  };

  WarRoom.prototype.applyState = function (s) {
    this.state = s;
    var serverMs = Date.parse(s.server_time);
    this.serverOffset = isFinite(serverMs) ? serverMs - Date.now() : 0;
    var inc = isObj(s.incident) ? s.incident : {};
    var incId = typeof inc.incident_id === 'string' && INC_RE.test(inc.incident_id) ? inc.incident_id : '';
    this.incLabel.textContent = incId;
    if (inc.state === 'closed') {
      this.showBanner(this.t('wr.ui.closed_banner'), false);
      this.setPosting(false);
    } else {
      this.setPosting(s.can_post !== false);
    }
    if (s.chain === 'changed') { this.onIntegrity(); }
    this.renderSeal(isObj(s.seal) ? s.seal : {});
    this.renderAssets(arr(s.assets));
    this.renderCards(arr(s.cards));
    this.askEnrichment(arr(s.cards), isObj(s.ai) ? s.ai : {});
  };

  WarRoom.prototype.setPosting = function (allowed) {
    (this.talkForms || []).forEach(function (f) {
      var controls = f.querySelectorAll('textarea, button, input');
      for (var i = 0; i < controls.length; i++) { controls[i].disabled = !allowed; }
    });
  };

  WarRoom.prototype.renderSeal = function (seal) {
    var t = this.t;
    var names = arr(seal.names).map(function (n) { return str(n, 120); }).join(', ');
    var text;
    if (seal.state === 'active') {
      var mins = typeof seal.remaining_s === 'number' ? Math.max(0, Math.floor(seal.remaining_s / 60)) : 0;
      text = t('wr.ui.seal_active', { who: names, minutes: mins }) + ' ' +
        t(seal.mode === 'live' ? 'wr.ui.seal_live' : 'wr.ui.seal_dry_run');
    } else {
      text = t('wr.ui.seal_none');
    }
    this.sealLine.textContent = text;
    clear(this.participants);
    if (names) {
      this.participants.appendChild(el('h4', 'wr-sub', t('wr.ui.participants')));
      var ul = el('ul', 'wr-people');
      arr(seal.names).forEach(function (n) {
        var li = el('li', 'wr-person');
        li.appendChild(icon('person'));
        li.appendChild(el('span', '', str(n, 120)));
        ul.appendChild(li);
      });
      this.participants.appendChild(ul);
    }
  };

  WarRoom.prototype.renderAssets = function (assets) {
    var t = this.t;
    clear(this.assetsBox);
    if (!assets.length) { return; }
    this.assetsBox.appendChild(el('h4', 'wr-sub', t('wr.card.label.assets')));
    var ul = el('ul', 'wr-asset-list');
    assets.forEach(function (a) {
      if (!isObj(a)) { return; }
      var li = el('li', 'wr-asset');
      li.appendChild(el('span', 'wr-asset-label', KEY_RE.test(str(a.label_key)) ? t(a.label_key) : ''));
      li.appendChild(el('span', 'wr-asset-why', KEY_RE.test(str(a.why_key)) ? t(a.why_key) : ''));
      var targets = arr(a.targets).map(function (x) { return str(x, 200); }).join(', ');
      if (targets) { li.appendChild(el('span', 'wr-asset-targets wr-mono', targets)); }
      ul.appendChild(li);
    });
    this.assetsBox.appendChild(ul);
  };

  WarRoom.prototype.askEnrichment = function (cards, ai) {
    if (this.surface !== 'desktop' || !ai.enrich) { return; }
    var self = this;
    cards.forEach(function (c) {
      if (!isObj(c) || !CARD_RE.test(str(c.card_id))) { return; }
      var key = c.card_id + '|' + c.version + '|' + self.lang;
      if (self.enrichAsked[key]) { return; }
      self.enrichAsked[key] = true;
      self.post('enrich', { cardId: c.card_id, lang: self.lang });
    });
  };

  WarRoom.prototype.nowMs = function () { return Date.now() + this.serverOffset; };

  WarRoom.prototype.countdownText = function (card) {
    var t = this.t;
    var esc = isObj(card.escalation) ? card.escalation : {};
    var mins = minutesBetween(esc.started_at, this.nowMs());
    var lines = [];
    if (mins !== null) {
      var budget = typeof esc.breakout_budget_s === 'number' ? esc.breakout_budget_s : 1740;
      lines.push(mins * 60 >= budget ? t('wr.countdown.over') : t('wr.countdown.breakout', { minutes: mins }));
    }
    var seal = this.state && isObj(this.state.seal) ? this.state.seal : {};
    if (seal.state === 'active' && typeof seal.remaining_s === 'number') {
      lines.push(t('wr.countdown.seal', { minutes: Math.max(0, Math.floor(seal.remaining_s / 60)) }));
    }
    return { visible: lines.join(' '), sr: mins === null ? '' : t('wr.countdown.sr', { minutes: mins }), mins: mins };
  };

  WarRoom.prototype.renderCards = function (cards) {
    var self = this;
    clear(this.cardsBox);
    this.cardNodes = {};
    // Pending cards first (the pinned card on phones is the first child).
    var order = { waiting_second: 0, waiting: 1, approved: 2, running: 3, advice: 4, watching: 5 };
    var list = cards.filter(isObj).slice().sort(function (a, b) {
      var oa = order.hasOwnProperty(a.state) ? order[a.state] : 9;
      var ob = order.hasOwnProperty(b.state) ? order[b.state] : 9;
      return oa - ob;
    });
    list.forEach(function (card, i) {
      var node = self.renderCard(card, i);
      if (node) { self.cardsBox.appendChild(node); }
    });
  };

  WarRoom.prototype.cardText = function (card) {
    var rendered = isObj(card.rendered) ? card.rendered : {};
    var enr = this.enriched[card.card_id];
    if (enr && enr.version === card.version && enr.lang === this.lang && !this.showOriginal[card.card_id]) {
      var merged = {};
      for (var k in rendered) { if (Object.prototype.hasOwnProperty.call(rendered, k)) { merged[k] = rendered[k]; } }
      ['what_happening', 'analogy', 'risk_wait', 'why_recommended'].forEach(function (f) {
        if (typeof enr.fields[f] === 'string' && enr.fields[f]) { merged[f] = enr.fields[f]; }
      });
      ['what_go_does', 'risk_go'].forEach(function (f) {
        if (typeof enr.fields[f] === 'string' && enr.fields[f]) { merged[f] = [enr.fields[f]]; }
      });
      return { text: merged, reworded: true };
    }
    return { text: rendered, reworded: false };
  };

  WarRoom.prototype.renderCard = function (card, index) {
    var t = this.t;
    var self = this;
    var cardId = str(card.card_id);
    if (!CARD_RE.test(cardId)) { return null; }
    var view = this.cardText(card);
    var r = view.text;
    var region = el('article', 'wr-card wr-card-' + (/^[a-z_]{1,20}$/.test(str(card.state)) ? card.state : 'other'));
    region.setAttribute('role', 'region');
    var titleId = 'wr-card-title-' + cardId;
    region.setAttribute('aria-labelledby', titleId);
    if (index === 0) { region.classList.add('wr-card-pinned'); }

    var head = el('div', 'wr-card-head');
    var h = el('h4', 'wr-card-title', str(r.title, 300) || t('wr.ui.event.card'));
    h.id = titleId;
    head.appendChild(h);
    var approvals = isObj(card.approvals) ? card.approvals : {};
    var have = arr(approvals.have).filter(isObj);
    var stateKey = 'wr.state.' + str(card.state);
    head.appendChild(el('p', 'wr-card-state', t(stateKey, { who: have.length ? str(have[0].name, 120) : '' })));

    // Countdown first, above the title: visible on every card without scrolling (5.5 rule 9), however long the
    // title wraps (a long German title in wide fonts such as Noto pushed it below the fold). The card stays a
    // region labelled by its title (aria-labelledby), so the order does not change what the card is called.
    var cd = this.countdownText(card);
    var countdown = el('div', 'wr-countdown');
    countdown.appendChild(icon('clock'));
    var cdText = el('span', 'wr-countdown-text', cd.visible);
    cdText.setAttribute('aria-live', 'off');
    countdown.appendChild(cdText);
    var cdSr = el('span', 'wr-sr-only', cd.sr);
    cdSr.setAttribute('aria-live', 'polite');
    countdown.appendChild(cdSr);
    region.appendChild(countdown);
    region.appendChild(head);

    if (view.reworded) {
      var badge = el('p', 'wr-chip wr-chip-ai');
      badge.appendChild(icon('spark'));
      badge.appendChild(el('span', '', t('wr.ui.ai_reworded')));
      region.appendChild(badge);
    }

    // Analogy first (small screens read it first), then the other fields with labels.
    var dl = el('dl', 'wr-fields');
    function field(labelKey, value, cls) {
      if (Array.isArray(value) ? !value.length : !value) { return; }     // nothing to say: no empty row
      var dt = el('dt', 'wr-field-name', t(labelKey));
      var dd = el('dd', 'wr-field-value' + (cls ? ' ' + cls : ''));
      if (Array.isArray(value)) {
        if (value.length > 1) {
          var ol = el('ol', 'wr-steps');
          value.forEach(function (v) { ol.appendChild(el('li', '', str(v, 800))); });
          dd.appendChild(ol);
        } else {
          dd.textContent = str(value[0], 800);
        }
      } else {
        dd.textContent = str(value, 800);
      }
      dl.appendChild(dt);
      dl.appendChild(dd);
    }
    // Advice and watching cards run nothing: no "what approving does", no "risk if we act", no "can it be undone".
    var runsNothing = card.kind === 'advice' || card.state === 'advice' || card.state === 'watching';
    field('wr.card.label.analogy', r.analogy, 'wr-analogy');
    field('wr.card.label.what_happening', r.what_happening);
    field(runsNothing ? 'wr.card.label.what_happens_now' : 'wr.card.label.what_go_does', arr(r.what_go_does));
    if (!runsNothing) { field('wr.card.label.risk_go', arr(r.risk_go)); }
    field('wr.card.label.risk_wait', r.risk_wait);
    field('wr.card.label.why_recommended', r.why_recommended);
    if (!runsNothing) { field('wr.card.label.undo', r.undo); }
    region.appendChild(dl);

    var assets = arr(r.assets).filter(isObj);
    if (assets.length) {
      var as = el('div', 'wr-card-assets');
      as.appendChild(el('h5', 'wr-sub', t('wr.card.label.assets')));
      var ul = el('ul', 'wr-asset-list');
      assets.forEach(function (a) {
        var li = el('li', 'wr-asset');
        li.appendChild(el('span', 'wr-asset-label', str(a.label, 300)));
        li.appendChild(el('span', 'wr-asset-why', str(a.why, 400)));
        ul.appendChild(li);
      });
      as.appendChild(ul);
      region.appendChild(as);
    }

    // Two approval slots.
    if (card.kind !== 'advice' && card.state !== 'watching') {
      var slots = el('div', 'wr-slots');
      slots.appendChild(el('h5', 'wr-sub', t('wr.card.label.approvals')));
      var sl = el('ul', 'wr-slot-list');
      for (var i = 0; i < 2; i++) {
        var li = el('li', 'wr-slot' + (have[i] ? ' wr-slot-filled' : ''));
        li.appendChild(icon(have[i] ? 'check' : 'person'));
        var role = t(i === 0 ? 'wr.ui.role.first' : 'wr.ui.role.second');
        li.appendChild(el('span', 'wr-slot-role', role));
        li.appendChild(el('span', 'wr-slot-name', have[i] ? str(have[i].name, 120) : t('wr.ui.slot_empty')));
        sl.appendChild(li);
      }
      slots.appendChild(sl);
      region.appendChild(slots);
    }

    if (view.reworded || this.enriched[cardId]) {
      var toggle = this.button(this.showOriginal[cardId] ? t('wr.ui.show_reworded') : t('wr.ui.show_original'),
        'wr-btn-ghost');
      toggle.addEventListener('click', function () {
        self.showOriginal[cardId] = !self.showOriginal[cardId];
        if (self.state) { self.renderCards(arr(self.state.cards)); }
      });
      region.appendChild(toggle);
    }

    region.appendChild(this.renderActions(card, have));
    region.appendChild(this.renderTech(card));
    this.cardNodes[cardId] = { card: card, cdText: cdText, cdSr: cdSr, lastSrMin: cd.mins };
    return region;
  };

  WarRoom.prototype.renderTech = function (card) {
    var t = this.t;
    var det = el('details', 'wr-tech');
    var sum = el('summary', 'wr-tech-summary', t('wr.ui.tech_details'));
    det.appendChild(sum);
    var dl = el('dl', 'wr-fields wr-mono');
    function row(label, values) {
      if (!values.length) { return; }
      dl.appendChild(el('dt', 'wr-field-name', label));
      dl.appendChild(el('dd', 'wr-field-value', values.join(', ')));
    }
    row('verbs', arr(card.verbs).map(function (v) { return str(v, 80); }));
    row('targets', arr(card.targets).filter(isObj).map(function (x) { return str(x.display, 200); }));
    row(t('wr.ui.attack_ids'), arr(card.attack).map(function (v) { return str(v, 20); }));
    row(t('wr.ui.evidence_ids'), arr(card.evidence_ids).map(function (v) { return str(v, 80); }));
    row('card', [str(card.card_id) + ' v' + str(card.version), str(card.plan_id || '')]);
    det.appendChild(dl);
    return det;
  };

  // Buttons per state (5.6). The phone can be the second Go and any No-Go; the desktop delegates to the M2 routes.
  WarRoom.prototype.renderActions = function (card, have) {
    var t = this.t;
    var self = this;
    var box = el('div', 'wr-actions');
    // The phone decides only when the server says so (state.can_decide: an open, intact incident and a participant's
    // enrolled phone). The desktop decides through the M2 routes (opts.onDecide), which check people, devices and the
    // seal themselves; here it only needs an open incident whose record is intact.
    var st = this.state || {};
    var inc = isObj(st.incident) ? st.incident : {};
    var canDecide = this.surface === 'desktop' ?
      (typeof this.opts.onDecide === 'function' && inc.state !== 'closed' && st.chain !== 'changed') :
      (!this.state || st.can_decide !== false);
    var msg = el('p', 'wr-msg');
    msg.setAttribute('role', 'status');

    if (card.kind === 'advice') {
      var checked = this.button(t('wr.ui.checked'), 'wr-btn-go', 'check');
      var notNeeded = this.button(t('wr.ui.not_needed'), 'wr-btn-secondary', 'stop');
      checked.addEventListener('click', function () { self.sendNote(t('wr.advice.checked_note'), msg); });
      notNeeded.addEventListener('click', function () { self.sendNote(t('wr.advice.not_needed_note'), msg); });
      var row = el('div', 'wr-btn-row');
      row.appendChild(checked);
      row.appendChild(notNeeded);
      box.appendChild(row);
      box.appendChild(msg);
      return box;
    }
    var waiting = card.state === 'waiting' || card.state === 'waiting_second';
    if (!waiting || !canDecide) {
      if (this.surface === 'desktop' && (card.state === 'approved' || card.state === 'done')) {
        var run = card.state === 'approved' ? this.button(t('wr.ui.run_plan'), 'wr-btn-go', 'shield') : null;
        var undo = card.state === 'done' && card.reversible !== 'no' ?
          this.button(t('wr.ui.prepare_undo'), 'wr-btn-secondary', 'clock') : null;
        var row2 = el('div', 'wr-btn-row');
        if (run && typeof this.opts.onRun === 'function') {
          run.addEventListener('click', function () { self.opts.onRun(self.publicCard(card)); });
          row2.appendChild(run);
        }
        if (undo && typeof this.opts.onPrepareUndo === 'function') {
          undo.addEventListener('click', function () { self.opts.onPrepareUndo(self.publicCard(card)); });
          row2.appendChild(undo);
        }
        if (row2.firstChild) { box.appendChild(row2); }
      }
      return box;
    }

    if (this.surface === 'phone' && card.state === 'waiting_second' && have.length) {
      box.appendChild(el('p', 'wr-your-turn', t('wr.ui.your_turn', { who: str(have[0].name, 120) })));
    }
    var form = el('form', 'wr-decide');
    form.setAttribute('novalidate', 'novalidate');
    var nameIn = null;
    var codeIn = null;
    var overrideIn = null;
    if (this.surface === 'phone') {
      nameIn = el('input', 'wr-input');
      nameIn.type = 'text';
      nameIn.autocomplete = 'name';
      nameIn.maxLength = 120;
      form.appendChild(this.labelled(t('wr.ui.typed_name'), nameIn));
    }
    // The desktop gives the first Go (or the second, from another enrolled device); the phone only the second Go.
    if (this.surface === 'desktop' || card.state === 'waiting_second') {
      codeIn = el('input', 'wr-input');
      codeIn.type = 'text';
      codeIn.inputMode = 'numeric';
      codeIn.autocomplete = 'one-time-code';
      codeIn.maxLength = 10;
      form.appendChild(this.labelled(t('wr.ui.device_code'), codeIn));
    }
    if (card.needs_override && (this.surface === 'desktop' || card.state === 'waiting_second')) {
      overrideIn = el('input', 'wr-input');
      overrideIn.type = 'text';
      overrideIn.autocomplete = 'off';
      overrideIn.maxLength = 20;
      form.appendChild(this.labelled(t('wr.ui.override_phrase'), overrideIn));
    }
    var row3 = el('div', 'wr-btn-row wr-decide-row');
    var phoneCanGo = this.surface === 'desktop' || card.state === 'waiting_second';
    if (phoneCanGo) {
      var go = this.button(t('wr.ui.go'), 'wr-btn-go', 'check');
      go.setAttribute('aria-describedby', 'wr-go-help-' + card.card_id);
      go.addEventListener('click', function () {
        self.decide(card, 'go', { name: nameIn, code: codeIn, override: overrideIn }, msg);
      });
      row3.appendChild(go);
    }
    var nogo = this.button(t('wr.ui.no_go'), 'wr-btn-nogo', 'stop');
    nogo.addEventListener('click', function () {
      self.decide(card, 'no_go', { name: nameIn, code: codeIn, override: overrideIn }, msg);
    });
    row3.appendChild(nogo);
    form.appendChild(row3);
    var help = el('p', 'wr-hint', t('wr.ui.go_help'));
    help.id = 'wr-go-help-' + card.card_id;
    form.appendChild(help);
    form.appendChild(el('p', 'wr-hint', t('wr.ui.no_go_help')));
    form.addEventListener('submit', function (ev) { ev.preventDefault(); });
    form.appendChild(msg);
    box.appendChild(form);
    return box;
  };

  WarRoom.prototype.publicCard = function (card) {
    return { card_id: card.card_id, plan_id: card.plan_id || null, queue_card_id: card.queue_card_id || null,
      state: card.state, needs_override: card.needs_override || null, version: card.version };
  };

  WarRoom.prototype.decide = function (card, decision, inputs, msg) {
    var t = this.t;
    var self = this;
    msg.className = 'wr-msg';
    if (this.surface === 'desktop') {
      if (typeof this.opts.onDecide !== 'function') { msg.textContent = t('wr.unavailable'); return; }
      var res;
      var extra = { overridePhrase: inputs.override ? inputs.override.value.trim() : '',
        deviceCode: decision === 'go' && inputs.code ? inputs.code.value.replace(/\s+/g, '') : '' };
      if (inputs.code) { inputs.code.value = ''; }
      if (inputs.override) { inputs.override.value = ''; }
      try {
        res = this.opts.onDecide(this.publicCard(card), decision, extra);
      } catch (e) {
        msg.className = 'wr-msg wr-msg-error';
        msg.textContent = t('wr.api.io_error');
        return;
      }
      extra.deviceCode = '';
      if (res && typeof res.then === 'function') {
        res.then(function (body) {
          if (isObj(body) && body.ok === false) {
            msg.className = 'wr-msg wr-msg-error';
            msg.textContent = typeof body.message === 'string' ? str(body.message, 400) : self.errorText(body);
          } else {
            msg.textContent = '';
          }
          self.scheduleRefresh();
        }, function () { self.scheduleRefresh(); });
      }
      return;
    }
    var name = inputs.name ? inputs.name.value.trim() : '';
    if (!name) { msg.textContent = t('wr.api.not_real_name'); return; }
    var fields = { card_id: card.card_id, decision: decision, typed_name: name };
    if (decision === 'go') {
      var code = inputs.code ? inputs.code.value.replace(/\s+/g, '') : '';
      if (!/^\d{6,8}$/.test(code)) { msg.textContent = t('wr.api.bad_value'); return; }
      fields.device_code = code;
      if (inputs.override) { fields.override_phrase = inputs.override.value.trim(); }
    } else {
      fields.device_code = '';
    }
    this.post('decide', fields).then(function (body) {
      if (body && body.ok) {
        msg.textContent = '';
        if (inputs.code) { inputs.code.value = ''; }
        self.scheduleRefresh();
      } else {
        msg.className = 'wr-msg wr-msg-error';
        msg.textContent = self.errorText(body);
      }
    });
  };

  WarRoom.prototype.tickCountdowns = function () {
    for (var id in this.cardNodes) {
      if (!Object.prototype.hasOwnProperty.call(this.cardNodes, id)) { continue; }
      var n = this.cardNodes[id];
      var cd = this.countdownText(n.card);
      n.cdText.textContent = cd.visible;
      // The screen-reader text changes at most once a minute (5.5 rule 4).
      if (cd.mins !== n.lastSrMin) { n.cdSr.textContent = cd.sr; n.lastSrMin = cd.mins; }
    }
  };

  // --------------------------------------------------------------------------------------------------------------
  // Thread events
  WarRoom.prototype.actorName = function (ev) {
    var a = isObj(ev.actor) ? ev.actor : {};
    if (typeof a.name === 'string' && a.name) { return str(a.name, 120); }
    if (a.type === 'ai') { return this.t('wr.ai.title'); }
    return 'Axoltek';
  };

  WarRoom.prototype.classTitle = function (cls) {
    var key = 'wr.det.' + str(cls, 60) + '.title';
    return /^[a-z_]{1,60}$/.test(str(cls)) && this.t.has(key) ? this.t(key) : str(cls, 60);
  };

  WarRoom.prototype.eventSummary = function (ev) {
    var t = this.t;
    var d = isObj(ev.data) ? ev.data : {};
    var who = this.actorName(ev);
    switch (ev.kind) {
      case 'incident_opened': return t('wr.ui.event.incident_opened');
      case 'detection':
        if (typeof d.finding_id === 'string') { this.findingClass[d.finding_id] = d.detection_class; }
        return t('wr.ui.event.detection', { what: this.classTitle(d.detection_class) });
      case 'detection_update':
        return t('wr.ui.event.detection_update', { what: this.classTitle(this.findingClass[d.finding_id] || '') });
      // A bare number in brackets reads right in every language ("Steps suggested (1)"); no "1 steps".
      case 'plan_proposed': return t('wr.ui.event.plan_proposed', { steps: String(arr(d.verbs).length) });
      case 'plan_refused': return t('wr.ui.event.plan_refused');
      case 'card': return t('wr.ui.event.card');
      case 'card_enriched': return t('wr.ui.event.card_enriched');
      case 'approval_recorded':
        return t('wr.ui.event.approval_recorded', { who: str(d.name, 120),
          what: t(d.role === 'second' ? 'wr.ui.role.second' : 'wr.ui.role.first') });
      case 'decline_recorded': return t('wr.ui.event.decline_recorded', { who: str(d.name, 120) });
      case 'seal': {
        var sk = 'wr.ui.seal.' + str(d.stage, 40);
        return t('wr.ui.event.seal', { what: t.has(sk) ? t(sk) : str(d.stage, 40) });
      }
      case 'escalation': {
        var ek = 'wr.ui.esc.' + str(d.stage, 40);
        return t('wr.ui.event.escalation', { what: t.has(ek) ? t(ek) : str(d.stage, 40) });
      }
      case 'run': {
        var rk = 'wr.ui.run.' + str(d.status, 40);
        if (!t.has(rk)) { rk = 'wr.ui.run.' + str(d.phase, 40); }
        var what = t.has(rk) ? t(rk) : str(d.status, 40);
        var step = d.step === null || d.step === undefined ? '' : str(d.step, 6);
        // A whole-run event has no step number: its own template, never "Step : succeeded".
        if (!step) { return t('wr.ui.event.run_whole', { what: what }); }
        return t('wr.ui.event.run', { steps: step, what: what });
      }
      case 'watch_alert': return t('wr.ui.event.watch_alert', { what: str(d.watch_kind, 60) });
      case 'note': return t('wr.ui.event.note', { who: who });
      case 'question': return t('wr.ui.event.question', { who: who });
      case 'answer': return d.producer === 'model' ? t('wr.ui.ai_label') : t('wr.ui.ai_fallback_label');
      case 'injection_suspected': return t('wr.ui.event.injection_suspected');
      case 'incident_closed': return t('wr.ui.event.incident_closed', { who: str(d.by, 120) });
      default: return '';
    }
  };

  WarRoom.prototype.onEvent = function (ev) {
    if (!isObj(ev) || typeof ev.seq !== 'number' || ev.seq <= 0 || Math.floor(ev.seq) !== ev.seq) { return; }
    if (this.incidentId && ev.incident_id && ev.incident_id !== this.incidentId) { return; }
    if (this.seen[ev.seq] || ev.seq <= this.lastSeq) { return; }      // replay after reconnect: show once
    this.seen[ev.seq] = true;
    this.lastSeq = ev.seq;
    var d = isObj(ev.data) ? ev.data : {};
    if (ev.kind === 'card_enriched' && CARD_RE.test(str(d.card_id)) && isObj(d.fields)) {
      this.enriched[d.card_id] = { version: d.version, lang: d.lang, fields: d.fields };
    }
    if (ev.kind === 'injection_suspected') { this.injectionChip.hidden = false; }
    if (ev.kind === 'detection') { this.addSignal(d); }
    if (ev.kind === 'incident_closed') {
      this.showBanner(this.t('wr.ui.closed_banner'), false);
      this.setPosting(false);
    }
    this.appendLog(ev, d);
    if (REFRESH_KINDS[ev.kind]) { this.scheduleRefresh(); }
  };

  WarRoom.prototype.addSignal = function (d) {
    var li = el('li', 'wr-signal wr-sev-' + (/^(medium|high|critical)$/.test(str(d.severity)) ? d.severity : 'medium'));
    li.appendChild(icon('alert'));
    li.appendChild(el('span', 'wr-signal-title', this.classTitle(d.detection_class)));
    // Plain words only: the internal check id (D1-D9) is not shown to people.
    li.appendChild(el('span', 'wr-signal-meta', this.t('wr.ui.signal_meta', { signals: str(d.signals, 6),
      sources: str(d.independent_sources, 6) })));
    this.signalsList.appendChild(li);
  };

  WarRoom.prototype.appendLog = function (ev, d) {
    var t = this.t;
    if (this.logEmpty && this.logEmpty.parentNode) { this.logEmpty.parentNode.removeChild(this.logEmpty); }
    var li = el('li', 'wr-event wr-event-' + (/^[a-z_]{1,30}$/.test(str(ev.kind)) ? ev.kind : 'other'));
    li.setAttribute('data-seq', String(ev.seq));
    var head = el('div', 'wr-event-head');
    var when = Date.parse(ev.at);
    var time = el('time', 'wr-event-time', isFinite(when) ? new Date(when).toLocaleTimeString(this.lang,
      { hour: '2-digit', minute: '2-digit' }) : '');
    if (isFinite(when)) { time.setAttribute('datetime', new Date(when).toISOString()); }
    head.appendChild(time);
    head.appendChild(el('span', 'wr-event-summary', this.eventSummary(ev)));
    li.appendChild(head);
    if (ev.kind === 'note' || ev.kind === 'question') {
      li.appendChild(el('p', 'wr-event-text', str(d.text, 1200)));
    } else if (ev.kind === 'answer') {
      li.classList.add(d.producer === 'model' ? 'wr-answer-model' : 'wr-answer-fallback');
      li.appendChild(el('p', 'wr-event-text', str(d.text, 1400)));
      var conf = 'wr.ui.confidence.' + str(d.confidence, 10);
      if (d.producer === 'model' && t.has(conf)) { li.appendChild(el('p', 'wr-hint', t(conf))); }
      if (typeof d.reason_key === 'string' && /^wr\.ai\.fallback\.[a-z_]{1,30}$/.test(d.reason_key)) {
        li.appendChild(el('p', 'wr-hint', t(d.reason_key)));
      }
      var cites = arr(d.cites).map(function (c) { return str(c, 80); }).filter(Boolean);
      if (cites.length) { li.appendChild(el('p', 'wr-hint wr-mono', t('wr.ui.ai_cites', { what: cites.join(', ') }))); }
    } else if (ev.kind === 'plan_refused' && typeof d.error === 'string') {
      var pk = 'wr.api.' + str(d.error, 40);
      li.appendChild(el('p', 'wr-hint', t('wr.plan.refused', { what: t.has(pk) ? t(pk) : str(d.error, 40) })));
    }
    this.log.appendChild(li);
    while (this.log.childNodes.length > MAX_LOG_ITEMS) { this.log.removeChild(this.log.firstChild); }
  };

  WarRoom.prototype.showBanner = function (text, isError) {
    this.banner.textContent = text;
    this.banner.className = 'wr-banner' + (isError ? ' wr-banner-error' : '');
    this.banner.hidden = !text;
  };

  WarRoom.prototype.onIntegrity = function () {
    this.showBanner(this.t('wr.ui.integrity_broken'), true);
    this.setPosting(false);
  };

  WarRoom.prototype.onBye = function (data) {
    var reason = isObj(data) && typeof data.reason === 'string' ? data.reason : 'server_stop';
    if (TERMINAL_BYE[reason]) {
      this.terminal = true;
      var key = reason === 'stop' ? 'wr.ui.bye.stop' : 'wr.api.' + reason;
      var what = this.t.has(key) ? this.t(key) : reason;
      this.showBanner(reason === 'stop' ? what : this.t('wr.ui.stream_ended', { what: what }), true);
      this.liveChip.hidden = true;
      if (reason === 'incident_closed' || reason === 'stop' || reason === 'thread_damaged') { this.setPosting(false); }
      this.closeStream();
    }
    // max_time / server_stop: the stream ends and the client reconnects with its last id.
  };

  WarRoom.prototype.onHello = function (data) {
    if (isObj(data) && data.chain === 'changed') { this.onIntegrity(); }
    if (this.hadError) {
      this.hadError = false;
      this.showBanner(this.t('wr.ui.reconnected'), false);
      var self = this;
      setTimeout(function () {
        if (self.banner.textContent === self.t('wr.ui.reconnected')) { self.showBanner('', false); }
      }, 5000);
      this.scheduleRefresh();
    }
    this.liveChip.hidden = false;
  };

  WarRoom.prototype.dispatch = function (eventName, dataText) {
    var data = parseJson(dataText);
    if (eventName === 'hello') { this.onHello(data); }
    else if (eventName === 'wr') { this.onEvent(data); }
    else if (eventName === 'integrity') { this.onIntegrity(); }
    else if (eventName === 'bye') { this.onBye(data); }
  };

  // --------------------------------------------------------------------------------------------------------------
  // Streams
  WarRoom.prototype.lastEventId = function () {
    return this.lastSeq > 0 && this.incidentIdForId ? this.incidentIdForId + '/' + this.lastSeq : '';
  };

  WarRoom.prototype.openStream = function () {
    if (this.stopped || this.terminal) { return; }
    if (this.surface === 'phone') { this.openEventSource(); } else { this.openFetchStream(); }
  };

  WarRoom.prototype.openEventSource = function () {
    var self = this;
    if (typeof EventSource !== 'function') { this.showBanner(this.t('wr.unavailable'), true); return; }
    var es = new EventSource(this.url('stream'));
    this.es = es;
    es.addEventListener('hello', function (e) { self.dispatch('hello', e.data); });
    es.addEventListener('wr', function (e) {
      if (typeof e.lastEventId === 'string') { self.noteId(e.lastEventId); }
      self.dispatch('wr', e.data);
    });
    es.addEventListener('integrity', function (e) { self.dispatch('integrity', e.data); });
    es.addEventListener('bye', function (e) { self.dispatch('bye', e.data); });
    es.onerror = function () {
      if (self.stopped || self.terminal) { return; }
      self.hadError = true;
      self.liveChip.hidden = true;
      self.showBanner(self.t('wr.ui.reconnecting'), false);
      // EventSource reconnects by itself with Last-Event-ID; when the server refused (closed state), retry.
      if (es.readyState === 2) { self.closeStream(); self.scheduleReconnect(); }
    };
  };

  WarRoom.prototype.noteId = function (id) {
    var m = /^(INC-\d{8}-[0-9A-F]{8})\/(\d{1,9})$/.exec(id || '');
    if (m) { this.incidentIdForId = m[1]; }
  };

  WarRoom.prototype.openFetchStream = function () {
    var self = this;
    if (typeof fetch !== 'function' || typeof AbortController !== 'function') {
      this.showBanner(this.t('wr.unavailable'), true);
      return;
    }
    var ctl = new AbortController();
    this.streamCtl = ctl;
    var headers = this.headers({ 'Accept': 'text/event-stream' });
    var last = this.lastEventId();
    if (last) { headers['Last-Event-ID'] = last; }
    fetch(this.url('stream'), { method: 'GET', headers: headers, credentials: 'same-origin', cache: 'no-store',
      redirect: 'error', signal: ctl.signal }).then(function (res) {
      if (!res.ok || !res.body) {
        return res.json().catch(function () { return {}; }).then(function (body) {
          if (res.status === 400 || res.status === 401 || res.status === 403 || res.status === 404) {
            self.terminal = true;
            self.showBanner(self.t('wr.ui.stream_ended', { what: self.errorText(body) }), true);
            return;
          }
          throw new Error('stream ' + res.status);
        });
      }
      var reader = res.body.getReader();
      var decoder = new TextDecoder('utf-8');
      var buffer = '';
      function pump() {
        return reader.read().then(function (chunk) {
          if (chunk.done) { return; }
          buffer += decoder.decode(chunk.value, { stream: true });
          if (buffer.length > 4 * 1024 * 1024) { throw new Error('frame too large'); }
          var parsed = parseSse(buffer);
          buffer = parsed.rest;
          parsed.frames.forEach(function (f) {
            if (f.id) { self.noteId(f.id); }
            if (f.comment !== null && !f.data) { return; }     // heartbeat
            self.dispatch(f.event, f.data);
          });
          if (self.terminal || self.stopped) { ctl.abort(); return; }
          return pump();
        });
      }
      return pump();
    }).then(function () {
      if (!self.stopped && !self.terminal) { self.scheduleReconnect(); }
    }, function () {
      if (self.stopped || self.terminal) { return; }
      self.hadError = true;
      self.liveChip.hidden = true;
      self.showBanner(self.t('wr.ui.reconnecting'), false);
      self.scheduleReconnect();
    });
  };

  WarRoom.prototype.scheduleReconnect = function () {
    var self = this;
    if (this.reconnectTimer || this.stopped || this.terminal) { return; }
    this.reconnectTimer = setTimeout(function () {
      self.reconnectTimer = null;
      self.openStream();
    }, RECONNECT_MS);
  };

  WarRoom.prototype.closeStream = function () {
    if (this.es) { try { this.es.close(); } catch (e) { /* ignore */ } this.es = null; }
    if (this.streamCtl) { try { this.streamCtl.abort(); } catch (e2) { /* ignore */ } this.streamCtl = null; }
  };

  WarRoom.prototype.stop = function () {
    this.stopped = true;
    this.closeStream();
    if (this.reconnectTimer) { clearTimeout(this.reconnectTimer); this.reconnectTimer = null; }
    if (this.refreshTimer) { clearTimeout(this.refreshTimer); this.refreshTimer = null; }
    if (this.tickTimer) { clearInterval(this.tickTimer); this.tickTimer = null; }
  };

  WarRoom.prototype.run = function () {
    var self = this;
    this.build();
    if (this.incidentId) { this.incidentIdForId = this.incidentId; this.incLabel.textContent = this.incidentId; }
    this.loadState();
    this.openStream();
    this.tickTimer = setInterval(function () { self.tickCountdowns(); }, COUNTDOWN_TICK_MS);
  };

  // --------------------------------------------------------------------------------------------------------------
  function validBasePath(p) {
    return typeof p === 'string' && /^\/(?!\/)[A-Za-z0-9._~%\/-]{0,400}$/.test(p) && p.indexOf('..') < 0;
  }

  function start(rootEl, opts) {
    if (!rootEl || rootEl.nodeType !== 1) { throw new TypeError('AxoltekWarroom.start: rootEl'); }
    var o = isObj(opts) ? opts : {};
    var surface = o.surface === 'phone' ? 'phone' : 'desktop';
    if (!validBasePath(o.basePath)) { throw new TypeError('AxoltekWarroom.start: basePath'); }
    if (surface === 'desktop' && !(typeof o.incidentId === 'string' && INC_RE.test(o.incidentId))) {
      throw new TypeError('AxoltekWarroom.start: incidentId');
    }
    var clean = {
      surface: surface,
      basePath: o.basePath.replace(/\/+$/, ''),
      incidentId: surface === 'desktop' ? o.incidentId : (typeof o.incidentId === 'string' &&
        INC_RE.test(o.incidentId) ? o.incidentId : null),
      token: typeof o.token === 'string' ? o.token : null,
      csrf: typeof o.csrf === 'string' ? o.csrf : '',
      sessionToken: typeof o.sessionToken === 'string' ? o.sessionToken : '',
      eng: typeof o.eng === 'string' ? o.eng : '',
      lang: typeof o.lang === 'string' ? o.lang : null,
      strings: isObj(o.strings) ? o.strings : null,
      getPerson: typeof o.getPerson === 'function' ? o.getPerson : null,
      onDecide: typeof o.onDecide === 'function' ? o.onDecide : null,
      onRun: typeof o.onRun === 'function' ? o.onRun : null,
      onPrepareUndo: typeof o.onPrepareUndo === 'function' ? o.onPrepareUndo : null
    };
    var room = new WarRoom(rootEl, clean);
    room.run();
    return { stop: function () { room.stop(); }, refresh: function () { room.scheduleRefresh(); } };
  }

  // Exposed for the unit harness of test-warroom-responsive.mjs only through the frozen API object.
  var api = Object.freeze({ start: start, _parseSse: parseSse });
  try {
    Object.defineProperty(window, 'AxoltekWarroom', { value: api, writable: false, configurable: false });
  } catch (e) {
    window.AxoltekWarroom = api;
  }

  // The phone page starts itself from its data attributes (no inline script on the page).
  function autoStart() {
    var root = document.getElementById('wr-root');
    if (!root || root.getAttribute('data-surface') !== 'phone') { return; }
    start(root, { surface: 'phone', basePath: root.getAttribute('data-base-path') || '',
      csrf: root.getAttribute('data-csrf') || '' });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', autoStart);
  } else {
    autoStart();
  }
}());
