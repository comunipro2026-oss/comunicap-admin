/* Sesiones del panel: solo memoria, renovación y un reintento tras un 401. */
(function(root) {
  'use strict';
  function createClient({url, apiKey, fetchImpl = fetch, now = Date.now, onExpired = () => {}}) {
    let session = null;
    let refreshing = null;
    let generation = 0;
    const expired = () => Object.assign(new Error('La sesión venció. Volvé a ingresar; los datos del formulario se conservan.'), {code:'SESSION_EXPIRED'});
    function invalidate(expected) {
      if (session === expected) { session = null; onExpired(); }
      throw expired();
    }
    function assignSession(data) {
      session = {
        access_token:data.access_token,
        refresh_token:data.refresh_token || '',
        expires_at:data.expires_at ? data.expires_at * 1000 : now() + (data.expires_in || 3600) * 1000,
        user_id:data.user?.id || data.user_id,
        email:data.user?.email || data.email
      };
    }
    async function request(url, options) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 15000);
      try { return await fetchImpl(url, {...options, signal:controller.signal}); }
      catch(e) { throw new Error(e.name === 'AbortError' ? 'El servidor demoró demasiado. Volvé a intentar; los datos se conservan.' : 'No se pudo conectar. Volvé a intentar; los datos se conservan.'); }
      finally { clearTimeout(timer); }
    }
    async function refresh() {
      if (refreshing && refreshing.session === session) return refreshing.promise;
      const previous = session;
      if (!previous?.refresh_token) return invalidate(previous);
      const pending = {session:previous};
      pending.promise = (async () => {
        const res = await request(url + '/auth/v1/token?grant_type=refresh_token', {
          method:'POST', headers:{'Content-Type':'application/json', apikey:apiKey},
          body:JSON.stringify({refresh_token:previous.refresh_token})
        });
        const data = await res.json().catch(() => ({}));
        if (session !== previous) throw expired(); // no restaurar una sesión cerrada o reemplazada
        if ([400,401,403,422].includes(res.status)) return invalidate(previous);
        if (!res.ok) throw new Error(res.status === 429 ? 'Demasiados intentos. Esperá un momento y volvé a intentar.' : 'No se pudo renovar la sesión. Volvé a intentar; los datos se conservan.');
        if (!data.access_token || !data.refresh_token) throw new Error('No se pudo renovar la sesión. Volvé a intentar.');
        assignSession({...previous,...data,expires_at:data.expires_at});
        return session.access_token;
      })();
      refreshing = pending;
      try { return await pending.promise; }
      finally { if (refreshing === pending) refreshing = null; }
    }
    async function token() {
      if (!session?.access_token) return invalidate(session);
      if (session.expires_at <= now() + 60000) return refresh();
      return session.access_token;
    }
    async function authenticatedFetch(target, options = {}) {
      const send = accessToken => request(target, {...options, headers:{...options.headers, Authorization:'Bearer '+accessToken}});
      const started = generation;
      const used = await token();
      if (started !== generation) throw expired();
      const res = await send(used);
      if (res.status !== 401) return res; // no repetir escrituras ante errores de red, 403 o 5xx
      if (!session || started !== generation) throw expired();
      // Otra petición pudo haber renovado el token mientras esta esperaba.
      const renewed = session.access_token === used ? await refresh() : await token();
      const retried = await send(renewed);
      if (retried.status === 401) {
        if (session?.access_token === renewed) return invalidate(session);
        throw expired();
      }
      return retried;
    }
    return {setSession:data=>{generation++;assignSession(data);}, getSession:()=>session, clearSession:()=>{generation++;session=null;}, authenticatedFetch};
  }
  root.ComuniCAPAdminAuth = {createClient};
  if (typeof module !== 'undefined') module.exports = root.ComuniCAPAdminAuth;
})(typeof window !== 'undefined' ? window : globalThis);
