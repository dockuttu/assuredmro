/* Assured MRO website chat box. Answers come from Grok through /portal/chat; details left here are emailed to Dr. Arora. */
(function () {
  if (window.__amroChat) return; window.__amroChat = true;
  var API = '/portal/chat', LEAD = '/portal/chat/lead';
  var history = [], busy = false, offline = false;
  var css = '' +
    '#amro-chat-btn{position:fixed;right:20px;bottom:20px;z-index:9998;background:#0e7c74;color:#fff;border:0;border-radius:999px;padding:15px 22px;font:800 18px/1 Inter,system-ui,sans-serif;box-shadow:0 8px 24px rgba(11,37,69,.3);cursor:pointer}' +
    '#amro-chat-btn:hover{background:#0b655f}' +
    '#amro-chat{position:fixed;right:20px;bottom:86px;z-index:9999;width:min(400px,calc(100vw - 24px));height:min(600px,calc(100vh - 110px));background:#fff;border-radius:16px;box-shadow:0 16px 48px rgba(11,37,69,.35);display:none;flex-direction:column;overflow:hidden;font:600 17px/1.5 Inter,system-ui,sans-serif;color:#111827}' +
    '#amro-chat.open{display:flex}' +
    '#amro-chat header{background:#0b2545;color:#fff;padding:14px 16px;display:flex;justify-content:space-between;align-items:center}' +
    '#amro-chat header b{font-size:18px;font-weight:800}#amro-chat header small{display:block;font-weight:600;color:#cfe9e5;font-size:14px}' +
    '#amro-chat header button{background:none;border:0;color:#fff;font-size:28px;cursor:pointer;line-height:1}' +
    '#amro-log{flex:1;overflow-y:auto;padding:14px;background:#f4f7f9}' +
    '.amro-m{max-width:88%;margin:0 0 10px;padding:10px 13px;border-radius:12px;white-space:pre-wrap;word-wrap:break-word}' +
    '.amro-m.b{background:#fff;border:1px solid #dbe3ea;color:#111827}.amro-m.u{background:#0e7c74;color:#fff;margin-left:auto}' +
    '.amro-m a{color:#0b5f59;font-weight:800}.amro-m.u a{color:#fff}' +
    '#amro-form{display:flex;gap:8px;padding:10px;border-top:1px solid #dbe3ea;background:#fff}' +
    '#amro-form input{flex:1;font:600 17px Inter,system-ui,sans-serif;color:#111827;padding:11px 12px;border:2px solid #c9d3dc;border-radius:10px}' +
    '#amro-form button,#amro-lead button{background:#0e7c74;color:#fff;border:0;border-radius:10px;padding:0 16px;font:800 17px Inter,system-ui,sans-serif;cursor:pointer}' +
    '#amro-links{display:flex;gap:14px;padding:8px 12px 12px;background:#fff;font-size:15px;flex-wrap:wrap}' +
    '#amro-links a{color:#0b5f59;font-weight:800;cursor:pointer;text-decoration:underline}' +
    '#amro-lead{display:none;padding:12px;background:#fff;border-top:1px solid #dbe3ea;overflow-y:auto}' +
    '#amro-lead input,#amro-lead textarea{width:100%;box-sizing:border-box;margin:0 0 8px;font:600 16px Inter,system-ui,sans-serif;color:#111827;padding:10px;border:2px solid #c9d3dc;border-radius:10px}' +
    '#amro-lead button{padding:12px 16px;width:100%}';
  var st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);

  var btn = document.createElement('button'); btn.id = 'amro-chat-btn'; btn.type = 'button'; btn.textContent = 'Questions? Chat with us';
  var box = document.createElement('div'); box.id = 'amro-chat'; box.setAttribute('role', 'dialog'); box.setAttribute('aria-label', 'Chat with Assured MRO');
  box.innerHTML = '<header><div><b>Assured MRO</b><small>Ask about MRO services, pricing or getting started</small></div><button type="button" aria-label="Close">×</button></header>' +
    '<div id="amro-log" aria-live="polite"></div>' +
    '<form id="amro-form"><input id="amro-in" maxlength="800" placeholder="Type your question…" autocomplete="off" aria-label="Your question"><button type="submit">Send</button></form>' +
    '<div id="amro-links"><a id="amro-open-lead">Leave your details</a><a href="/portal/signup">Sign up online</a><a href="tel:7182132964">Call 718-213-2964</a></div>' +
    '<form id="amro-lead"><p style="margin:0 0 8px;font-weight:800">Leave your details and Dr. Arora will get back to you.</p>' +
    '<input name="name" placeholder="Your name" required maxlength="120"><input name="company" placeholder="Company" maxlength="160">' +
    '<input name="email" type="email" placeholder="Email" required maxlength="200"><input name="phone" placeholder="Phone (optional)" maxlength="40">' +
    '<textarea name="message" rows="3" placeholder="What can we help with?" maxlength="2000"></textarea>' +
    '<input name="website" tabindex="-1" autocomplete="off" style="position:absolute;left:-9999px" aria-hidden="true">' +
    '<button type="submit">Send my details</button></form>';
  document.body.appendChild(btn); document.body.appendChild(box);
  var log = box.querySelector('#amro-log'), input = box.querySelector('#amro-in'), lead = box.querySelector('#amro-lead');

  function esc(s) { return s.replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  function linkify(s) { return esc(s).replace(/(https?:\/\/[^\s)]+|info@assuredmro\.com)/g, function (u) { return '<a href="' + (u.indexOf('@') > 0 ? 'mailto:' + u : u) + '" target="_blank" rel="noopener">' + u + '</a>'; }); }
  function add(role, text) { var d = document.createElement('div'); d.className = 'amro-m ' + (role === 'user' ? 'u' : 'b'); d.innerHTML = linkify(text); log.appendChild(d); log.scrollTop = log.scrollHeight; return d; }
  function showLead(msg) { lead.style.display = 'block'; if (msg) add('assistant', msg); lead.querySelector('[name=name]').focus(); }

  var greeted = false;
  function open() { box.classList.add('open'); if (!greeted) { greeted = true; add('assistant', "Hi! I can answer questions about Assured MRO's services, pricing and how to get started. What would you like to know?"); } input.focus(); }
  btn.addEventListener('click', function () { box.classList.contains('open') ? box.classList.remove('open') : open(); });
  box.querySelector('header button').addEventListener('click', function () { box.classList.remove('open'); });
  box.querySelector('#amro-open-lead').addEventListener('click', function () { showLead(); });

  box.querySelector('#amro-form').addEventListener('submit', function (e) {
    e.preventDefault(); var q = input.value.trim(); if (!q || busy) return;
    input.value = ''; add('user', q); history.push({ role: 'user', content: q });
    if (offline) { showLead('Our chat assistant is offline right now. Leave your details below and Dr. Arora will reply, usually the same business day.'); return; }
    busy = true; var wait = add('assistant', '…');
    fetch(API, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ messages: history.slice(-12) }) })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        wait.remove();
        if (d.ok) { add('assistant', d.reply); history.push({ role: 'assistant', content: d.reply }); }
        else if (d.offline) { offline = true; showLead('Our chat assistant is offline right now. Leave your details below and Dr. Arora will reply, usually the same business day.'); }
        else add('assistant', d.error || 'Sorry, something went wrong. Please email info@assuredmro.com.');
      })
      .catch(function () { wait.remove(); add('assistant', 'Sorry, I couldn\'t connect. Please email info@assuredmro.com.'); })
      .then(function () { busy = false; });
  });

  lead.addEventListener('submit', function (e) {
    e.preventDefault(); var f = new FormData(lead), data = { transcript: history.slice(-16) };
    f.forEach(function (v, k) { data[k] = v; });
    var b = lead.querySelector('button'); b.disabled = true; b.textContent = 'Sending…';
    fetch(LEAD, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (d.ok) { lead.style.display = 'none'; lead.reset(); add('assistant', 'Thank you! Dr. Arora will be in touch soon. You can also sign up anytime at https://assuredmro.com/portal/signup'); }
        else add('assistant', d.error || 'Sorry, that didn\'t go through. Please email info@assuredmro.com.');
      })
      .catch(function () { add('assistant', 'Sorry, that didn\'t go through. Please email info@assuredmro.com.'); })
      .then(function () { b.disabled = false; b.textContent = 'Send my details'; });
  });
})();
