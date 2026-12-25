import { state } from './state.js';

const tables = new Set(['services', 'endpoints', 'offers', 'evidence', 'machines', 'links',
  'knocks', 'mdns_records', 'dns_records', 'udp_bindings', 'attention']);

export function startUiStream(api, render) {
  const es = api.events('/v1/watch/ui');
  const signal = connected => {
    state.connected = connected;
    render('connected');
  };
  es.onopen = () => signal(true);
  es.onerror = () => signal(false);
  function listen(name, apply) {
    es.addEventListener(name, event => {
      try { apply(JSON.parse(event.data)); }
      catch (error) { console.error('Invalid Koi event', name, error); }
    });
  }
  listen('table', ({source, answer}) => {
    if (!tables.has(source) || !Array.isArray(answer?.value)) return;
    state[source] = answer.value;
    render(source);
  });
  listen('https_info', info => {
    state.httpsInfo = info;
    render('httpsInfo');
  });
  listen('activity', item => {
    if (Array.isArray(item.events)) state.activity = item.events.slice(-200);
    else if (item.data?.seq != null) state.activity = [...state.activity.slice(-199), item.data];
    else return;
    render('activity');
  });
  return es;
}
