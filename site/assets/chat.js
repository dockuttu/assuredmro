/* Google Ads tag (public marketing pages only). Counts a lead when someone clicks through to the quote form.
   Online signups are counted once, on the page shown right after signup. No form contents are sent to Google. */
(function () {
  if (window.__amroAds) return; window.__amroAds = true;
  var ID = 'AW-17936612075', LEAD = ID + '/wqDWCP3DkPQbEOv16-hC';
  window.dataLayer = window.dataLayer || [];
  window.gtag = window.gtag || function () { window.dataLayer.push(arguments); };
  window.gtag('js', new Date());
  window.gtag('config', ID);
  var s = document.createElement('script');
  s.async = true; s.src = 'https://www.googletagmanager.com/gtag/js?id=' + ID;
  document.head.appendChild(s);
  document.addEventListener('click', function (e) {
    var a = e.target && e.target.closest ? e.target.closest('a[href*="form.jotform.com/262617390750055"]') : null;
    if (a) window.gtag('event', 'conversion', { send_to: LEAD });
  }, true);
})();

/* Assured MRO website chat box. Answers come from Grok through /portal/chat; details left here are emailed to Dr. Arora. */
(function () {
  if (window.__amroChat) return; window.__amroChat = true;
  var API = '/portal/chat', LEAD = '/portal/chat/lead';
  var history = [], busy = false, offline = false;
  var GREETING = "Hi! I can help you find the right Assured MRO plan in two quick steps. Are you an employer, a C/TPA, or a lab / collection site? And roughly how many drug test results do you expect per month?";
  var CHIPS = [
    { label: "I'm a C/TPA", text: "I'm a C/TPA" },
    { label: "Employer MRO pricing", text: "Employer MRO pricing" },
    { label: "How to switch MROs", text: "How to switch MROs" },
    { label: "Talk to Dr. Arora", lead: true }
  ];
  var css = '' +
    '#amro-chat-btn{position:fixed;right:20px;bottom:20px;z-index:9998;background:#0e7c74;color:#fff;border:0;border-radius:999px;padding:15px 22px;font:800 18px/1 Inter,system-ui,sans-serif;box-shadow:0 8px 24px rgba(11,37,69,.3);cursor:pointer}' +
    '#amro-chat-btn:hover{background:#0b655f}' +
    '#amro-chat{position:fixed;right:20px;bottom:20px;z-index:9999;width:min(420px,calc(100vw - 24px));height:min(620px,calc(100vh - 100px));background:#fff;border-radius:16px;box-shadow:0 16px 48px rgba(11,37,69,.35);display:none;flex-direction:column;overflow:hidden;font:600 17px/1.5 Inter,system-ui,sans-serif;color:#111827}' +
    '#amro-chat.open{display:flex}' +
    '#amro-chat header{background:#0b2545;color:#fff;padding:14px 16px;display:flex;justify-content:space-between;align-items:center}' +
    '#amro-chat header b{font-size:18px;font-weight:800}#amro-chat header small{display:block;font-weight:600;color:#cfe9e5;font-size:14px}' +
    '#amro-chat header button{background:none;border:0;color:#fff;font-size:28px;cursor:pointer;line-height:1}' +
    '#amro-privacy{padding:8px 12px;background:#fff6e8;color:#7a4b00;font-size:13px;font-weight:700;border-bottom:1px solid #f0d7a8}' +
    '#amro-log{flex:1;overflow-y:auto;padding:14px;background:#f4f7f9}' +
    '.amro-m{max-width:88%;margin:0 0 10px;padding:10px 13px;border-radius:12px;white-space:pre-wrap;word-wrap:break-word}' +
    '.amro-m.b{background:#fff;border:1px solid #dbe3ea;color:#111827}.amro-m.u{background:#0e7c74;color:#fff;margin-left:auto}' +
    '.amro-m a{color:#0b5f59;font-weight:800}.amro-m.u a{color:#fff}' +
    '#amro-chips{display:flex;flex-wrap:wrap;gap:8px;padding:0 12px 10px;background:#f4f7f9}' +
    '#amro-chips button{background:#fff;border:2px solid #0e7c74;color:#0b5f59;border-radius:999px;padding:7px 12px;font:700 14px Inter,system-ui,sans-serif;cursor:pointer}' +
    '#amro-chips button:hover{background:#e6f4f2}' +
    '#amro-form{display:flex;gap:8px;padding:10px;border-top:1px solid #dbe3ea;background:#fff}' +
    '#amro-form input{flex:1;font:600 17px Inter,system-ui,sans-serif;color:#111827;padding:11px 12px;border:2px solid #c9d3dc;border-radius:10px}' +
    '#amro-form button,#amro-lead button{background:#0e7c74;color:#fff;border:0;border-radius:10px;padding:0 16px;font:800 17px Inter,system-ui,sans-serif;cursor:pointer}' +
    '#amro-links{display:flex;gap:14px;padding:8px 12px 12px;background:#fff;font-size:15px;flex-wrap:wrap}' +
    '#amro-links a{color:#0b5f59;font-weight:800;cursor:pointer;text-decoration:underline}' +
    '#amro-lead{display:none;padding:10px 12px;background:#fff;border-top:1px solid #dbe3ea;overflow-y:auto;flex:1}' +
    '#amro-lead input,#amro-lead textarea,#amro-lead select{width:100%;box-sizing:border-box;margin:0 0 6px;font:600 15px Inter,system-ui,sans-serif;color:#111827;padding:8px 10px;border:2px solid #c9d3dc;border-radius:10px;background:#fff}' +
    '#amro-lead button{padding:11px 16px;width:100%}' +
    '#amro-chat.lead-open #amro-log{flex:0 0 64px}' +
    '#amro-chat.lead-open #amro-chips,#amro-chat.lead-open #amro-form,#amro-chat.lead-open #amro-links,#amro-chat.lead-open #amro-privacy{display:none}' +
    '@media (max-width:640px){body{padding-bottom:76px}#amro-chat{right:8px;bottom:8px;width:calc(100vw - 16px);height:min(82vh,620px)}#amro-chat-btn{right:12px;bottom:12px;padding:13px 16px;font-size:16px}' +
    '#amro-form input{min-width:0}#amro-form button{flex:none}}';
  var st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);

  var btn = document.createElement('button'); btn.id = 'amro-chat-btn'; btn.type = 'button'; btn.textContent = 'Questions? Chat with us';
  var box = document.createElement('div'); box.id = 'amro-chat'; box.setAttribute('role', 'dialog'); box.setAttribute('aria-label', 'Chat with Assured MRO');
  box.innerHTML = '<header><div><b>Assured MRO</b><small>Find a plan, pricing, or how to get started</small></div><button type="button" aria-label="Close">×</button></header>' +
    '<div id="amro-privacy">Please never enter donor names or specific drug test results in this chat.</div>' +
    '<div id="amro-log" aria-live="polite"></div>' +
    '<div id="amro-chips"></div>' +
    '<form id="amro-form"><input id="amro-in" maxlength="800" placeholder="Type your question…" autocomplete="off" aria-label="Your question"><button type="submit">Send</button></form>' +
    '<div id="amro-links"><a id="amro-open-lead">Leave your details</a><a href="/portal/signup">Sign up online</a><a href="mailto:info@assuredmro.com">Email us</a></div>' +
    '<form id="amro-lead"><p style="margin:0 0 8px;font-weight:800">Leave your details and Dr. Arora will get back to you.</p>' +
    '<p style="margin:0 0 8px;font-size:14px;font-weight:700;color:#7a4b00">Do not include donor names or specific drug test results.</p>' +
    '<input name="name" placeholder="Your name" required maxlength="120"><input name="company" placeholder="Company" maxlength="160">' +
    '<input name="email" type="email" placeholder="Email" required maxlength="200"><input name="phone" placeholder="Phone (optional)" maxlength="40">' +
    '<select name="org_type" aria-label="Organization type"><option value="">Organization type (optional)</option><option>Employer</option><option>C/TPA</option><option>Lab / Collection Site</option></select>' +
    '<input name="volume" placeholder="Results per month (optional)" maxlength="40">' +
    '<textarea name="message" rows="3" placeholder="What can we help with?" maxlength="2000"></textarea>' +
    '<input name="website" tabindex="-1" autocomplete="off" style="position:absolute;left:-9999px" aria-hidden="true">' +
    '<button type="submit">Send my details</button></form>';
  document.body.appendChild(btn); document.body.appendChild(box);
  var log = box.querySelector('#amro-log'), input = box.querySelector('#amro-in'), lead = box.querySelector('#amro-lead');
  var chips = box.querySelector('#amro-chips');

  function esc(s) { return s.replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  function linkify(s) {
    return esc(s)
      .replace(/(https?:\/\/[^\s)]+|info@assuredmro\.com)/g, function (u) { return '<a href="' + (u.indexOf('@') > 0 ? 'mailto:' + u : u) + '" target="_blank" rel="noopener">' + u + '</a>'; })
      .replace(/(^|[\s(])(\/portal\/signup)/g, '$1<a href="/portal/signup">/portal/signup</a>');
  }
  function add(role, text) { var d = document.createElement('div'); d.className = 'amro-m ' + (role === 'user' ? 'u' : 'b'); d.innerHTML = linkify(text); log.appendChild(d); log.scrollTop = log.scrollHeight; return d; }
  function showLead(msg) { box.classList.add('lead-open'); lead.style.display = 'block'; hideChips(); if (msg) add('assistant', msg); lead.querySelector('[name=name]').focus(); }
  function goOffline(msg) { offline = true; showLead(msg || 'Our chat assistant is offline right now. Leave your details below and Dr. Arora will reply, usually the same business day.'); }
  function hideChips() { chips.style.display = 'none'; }
  function sendText(q) {
    if (!q || busy) return;
    add('user', q); history.push({ role: 'user', content: q }); hideChips();
    if (offline) { goOffline(); return; }
    busy = true; var wait = add('assistant', '…');
    fetch(API, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ messages: history.slice(-12) }) })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        wait.remove();
        if (d.ok) { add('assistant', d.reply); history.push({ role: 'assistant', content: d.reply }); }
        else if (d.offline) goOffline();
        else add('assistant', d.error || 'Sorry, something went wrong. Please email info@assuredmro.com.');
      })
      .catch(function () { wait.remove(); goOffline('Sorry, I couldn\'t connect. Leave your details below and Dr. Arora will reply, or email info@assuredmro.com.'); })
      .then(function () { busy = false; });
  }

  CHIPS.forEach(function (c) {
    var b = document.createElement('button'); b.type = 'button'; b.textContent = c.label;
    b.addEventListener('click', function () {
      if (c.lead) { hideChips(); showLead('Leave your name, email, company and monthly volume, and Dr. Arora will follow up. You can also email info@assuredmro.com.'); return; }
      sendText(c.text);
    });
    chips.appendChild(b);
  });

  var greeted = false;
  function open() {
    box.classList.add('open'); btn.style.display = 'none';
    if (!greeted) { greeted = true; add('assistant', GREETING); history.push({ role: 'assistant', content: GREETING }); }
    input.focus();
  }
  function close() { box.classList.remove('open'); btn.style.display = ''; }
  btn.addEventListener('click', function () { box.classList.contains('open') ? close() : open(); });
  box.querySelector('header button').addEventListener('click', close);
  box.querySelector('#amro-open-lead').addEventListener('click', function () { showLead(); });

  box.querySelector('#amro-form').addEventListener('submit', function (e) {
    e.preventDefault(); var q = input.value.trim(); if (!q) return;
    input.value = ''; sendText(q);
  });

  lead.addEventListener('submit', function (e) {
    e.preventDefault(); var f = new FormData(lead), data = { transcript: history.slice(-16) };
    f.forEach(function (v, k) { data[k] = v; });
    var b = lead.querySelector('button'); b.disabled = true; b.textContent = 'Sending…';
    fetch(LEAD, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (d.ok) { lead.style.display = 'none'; box.classList.remove('lead-open'); lead.reset(); add('assistant', 'Thank you! Dr. Arora will be in touch soon. You can also sign up anytime at https://assuredmro.com/portal/signup or email info@assuredmro.com.'); }
        else add('assistant', d.error || 'Sorry, that didn\'t go through. Please email info@assuredmro.com.');
      })
      .catch(function () { add('assistant', 'Sorry, that didn\'t go through. Please email info@assuredmro.com.'); })
      .then(function () { b.disabled = false; b.textContent = 'Send my details'; });
  });
})();
