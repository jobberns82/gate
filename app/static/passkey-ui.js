'use strict';
/* Passkeys in de pagina: inloggen en beheren. De pagina geeft de serververzoeken (post) en de eigen stijlnamen (klas) mee. */
window.passkeyUi = function ({ app, post, klas = {} }) {
  const el = (tag, klasse, ...kinderen) => { const n = document.createElement(tag); if (klasse) n.className = klasse; n.append(...kinderen); return n; };
  const naar = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const van = t => Uint8Array.from(atob(t.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  // een passkey hoort bij een https-adres met naam, dus niet bij een IP-adres
  const kan = () => window.isSecureContext && !!window.PublicKeyCredential && !/^[\d.]+$|:/.test(location.hostname);
  const tekst = e => e.name === 'NotAllowedError' || e.name === 'AbortError' ? 'Geannuleerd. Probeer het opnieuw.' : e.name === 'InvalidStateError' ? 'Dit apparaat heeft al een passkey voor ' + app + '.' : e.message;
  const apparaat = () => {
    const u = navigator.userAgent;
    return /iPhone/.test(u) ? 'iPhone' : /iPad/.test(u) || (/Macintosh/.test(u) && navigator.maxTouchPoints > 1) ? 'iPad' : /Macintosh/.test(u) ? 'Mac' : /Android/.test(u) ? 'Android' : /Windows/.test(u) ? 'Windows' : 'Passkey';
  };
  async function inloggen() {
    const v = await post('passkey/vraag', { host: location.hostname });
    const c = await navigator.credentials.get({ publicKey: { challenge: van(v.challenge), userVerification: 'required' } });
    const r = c.response;
    return post('passkey/inloggen', { id: naar(c.rawId), client: naar(r.clientDataJSON), auth: naar(r.authenticatorData), handtekening: naar(r.signature) });
  }
  async function toevoegen(wachtwoord) {
    const s = await post('passkeys/start', { wachtwoord });
    const c = await navigator.credentials.create({ publicKey: {
      rp: { name: app }, user: { id: van(s.userId), name: s.user, displayName: s.user }, challenge: van(s.challenge),
      pubKeyCredParams: s.algos.map(alg => ({ type: 'public-key', alg })), excludeCredentials: s.bekend.map(id => ({ type: 'public-key', id: van(id) })),
      authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' }, attestation: 'none' } });
    const r = c.response;
    await post('passkeys/nieuw', { id: naar(c.rawId), client: naar(r.clientDataJSON), auth: naar(r.getAuthenticatorData()), sleutel: naar(r.getPublicKey()), alg: r.getPublicKeyAlgorithm(), naam: apparaat() });
  }
  return {
    kan,
    // de inlogknop is alleen te zien als er voor dit adres een passkey is
    async toon(knop) {
      knop.hidden = true;
      if (!kan()) return;
      try { knop.hidden = !(await post('passkey/vraag', { host: location.hostname })).kan; } catch (e) { /* knop blijft weg */ }
    },
    koppel(knop, { klaar, fout }) {
      knop.classList.add('pk-login');
      knop.insertAdjacentHTML('afterbegin', '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="7.500" r="3.500"/><path d="M2.500 20a6.500 6.500 0 0 1 10-5.500"/><circle cx="18" cy="12.500" r="2.500"/><path d="M18 15v6M18 18.500h2.200"/></svg>');
      knop.addEventListener('click', async () => {
        fout(''); knop.disabled = true;
        try { await klaar(await inloggen()); } catch (e) { fout(tekst(e)); }
        knop.disabled = false;
      });
    },
    async beheer() {
      let lijst = (await post('passkeys/lijst', {})).lijst;
      return new Promise(klaar => {
        const mag = kan(), rijen = el('div', 'pk-lijst'), fout = el('p', 'tfa-fout');
        const ww = Object.assign(el('input', klas.veld), { type: 'password', autocomplete: 'current-password', required: true });
        const dicht = Object.assign(el('button', klas.nee, 'Sluiten'), { type: 'button' }), ja = Object.assign(el('button', klas.ja, 'Passkey toevoegen'), { type: 'submit' });
        const form = el('form', '', el('h3', 'tfa-titel', 'Passkeys'),
          el('p', 'tfa-uitleg', mag ? 'Log in met Face ID, Touch ID of de toegangscode van je apparaat, zonder wachtwoord en code. Via iCloud werkt een passkey op je iPhone en je Mac.'
            : 'Een passkey toevoegen kan alleen als je ' + app + ' opent via het https-adres. Op dit adres log je in met je wachtwoord.'),
          rijen, ...(mag ? [el('label', 'tfa-veld', 'Wachtwoord, om een passkey toe te voegen', ww)] : []), fout, el('div', 'tfa-knoppen', dicht, ...(mag ? [ja] : [])));
        const dlg = el('dialog', 'tfa-dlg', form);
        fout.setAttribute('role', 'alert'); form.autocomplete = 'off';
        const teken = () => {
          rijen.hidden = !lijst.length;
          rijen.replaceChildren(...lijst.map(k => {
            const weg = Object.assign(el('button', klas.nee, 'Verwijderen'), { type: 'button' });
            let zeker = false;
            weg.onclick = async () => {   // tweede klik is de bevestiging
              if (!zeker) { zeker = true; weg.textContent = 'Zeker weten?'; setTimeout(() => { zeker = false; weg.textContent = 'Verwijderen'; }, 4000); return; }
              fout.textContent = '';
              try { await post('passkeys/weg', { id: k.id }); lijst = lijst.filter(x => x.id !== k.id); teken(); } catch (e) { fout.textContent = tekst(e); }
            };
            return el('div', 'pk-rij', el('span', '', el('b', '', k.naam), el('small', '', k.adres + ', ' + new Date(k.gemaakt).toLocaleDateString('nl-NL', { day: 'numeric', month: 'long', year: 'numeric' }))), weg);
          }));
        };
        form.onsubmit = async e => {
          e.preventDefault(); if (!mag) return;
          fout.textContent = ''; ja.disabled = true;
          try { await toevoegen(ww.value); ww.value = ''; lijst = (await post('passkeys/lijst', {})).lijst; teken(); } catch (err) { fout.textContent = tekst(err); }
          ja.disabled = false;
        };
        dicht.onclick = () => dlg.close();
        dlg.addEventListener('close', () => { dlg.remove(); klaar(); });
        teken(); document.body.append(dlg); dlg.showModal();
      });
    },
  };
};
