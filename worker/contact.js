// Contact form gate: checks the Turnstile token, then forwards the message to Formspree.
// Secrets (set in Cloudflare, never in git): TURNSTILE_SECRET.
const FORMSPREE = 'https://formspree.io/f/mgayabpn';
const ORIGINS = ['https://jbwebsolutions.co.uk', 'https://www.jbwebsolutions.co.uk'];

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const cors = { 'Access-Control-Allow-Origin': ORIGINS.includes(origin) ? origin : ORIGINS[0], 'Vary': 'Origin',
                   'Access-Control-Allow-Methods': 'POST', 'Access-Control-Allow-Headers': 'Accept' };
    const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { ...cors, 'Content-Type': 'application/json' } });
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (req.method !== 'POST' || !ORIGINS.includes(origin)) return reply(403, { error: 'forbidden' });

    const ip = req.headers.get('CF-Connecting-IP') || '';
    const form = await req.formData();
    const token = form.get('cf-turnstile-response');
    const check = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: token || '', remoteip: ip }),
    }).then(r => r.json()).catch(() => ({ success: false }));
    if (!check.success) {
      console.warn('Turnstile verification failed'); // no IP or form contents logged
      return reply(400, { error: 'turnstile' });
    }

    form.delete('cf-turnstile-response');
    // Pass the visitor's browser details on, so Formspree's spam filter sees a real browser post, not a bare server request.
    const r = await fetch(FORMSPREE, { method: 'POST', body: form, headers: {
      Accept: 'application/json', Origin: origin, Referer: origin + '/', 'X-Forwarded-For': ip,
      'User-Agent': req.headers.get('User-Agent') || 'Mozilla/5.0', 'Accept-Language': req.headers.get('Accept-Language') || 'en-GB' } });
    return reply(r.ok ? 200 : 502, { ok: r.ok });
  },
};
