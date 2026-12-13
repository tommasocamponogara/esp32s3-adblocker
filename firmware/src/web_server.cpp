#include "web_server.h"
#include "app_version.h"

#include <cstring>
#include <string>

#include "cJSON.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_system.h"

static const char* TAG = "web_server";

static const char INDEX_HTML[] = R"HTML(<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>ESP32-S3 NoAds</title>
<style>
:root{--bg:#f2f2f7;--card:#ffffff;--sep:#e5e5ea;--fg:#1c1c1e;--sub:#8e8e93;--blue:#007aff;--green:#34c759;--orange:#ff9500;--red:#ff3b30;--inp:#f2f2f7;--seg:#e5e5ea}
@media(prefers-color-scheme:dark){:root{--bg:#000000;--card:#1c1c1e;--sep:#38383a;--fg:#ffffff;--sub:#8e8e93;--blue:#0a84ff;--green:#30d158;--orange:#ff9f0a;--red:#ff453a;--inp:#2c2c2e;--seg:#2c2c2e}}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","SF Pro Display",system-ui,sans-serif;background:var(--bg);color:var(--fg);padding:20px 16px 40px;-webkit-font-smoothing:antialiased}
.wrap{max-width:440px;margin:0 auto}
.hero{text-align:center;margin:6px 0 18px}
.logo{width:54px;height:54px;margin:0 auto 10px;border-radius:14px;background:linear-gradient(145deg,#0a84ff,#0055d4);display:flex;align-items:center;justify-content:center;box-shadow:0 6px 18px rgba(0,122,255,.28)}
.hero h1{margin:0;font-size:1.45rem;font-weight:700;letter-spacing:-.02em}
.pill{display:inline-flex;align-items:center;gap:6px;margin-top:8px;padding:4px 11px;border-radius:999px;background:var(--card);border:1px solid var(--sep);font-size:.8rem;font-weight:500;color:var(--sub)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--orange)}
.dot.ok{background:var(--green)}.dot.sync{background:var(--blue);animation:p 1s infinite alternate}
@keyframes p{from{opacity:.35}to{opacity:1}}
.seg{display:grid;grid-template-columns:1fr 1fr 1fr;background:var(--seg);padding:3px;border-radius:10px;margin-bottom:18px}
.seg button{border:0;background:transparent;color:var(--fg);font-size:.85rem;font-weight:600;padding:7px 4px;border-radius:8px;cursor:pointer;transition:.15s}
.seg button.on{background:var(--card);box-shadow:0 1px 4px rgba(0,0,0,.12)}
.sec{display:flex;justify-content:space-between;align-items:center;padding:0 12px 6px;font-size:.75rem;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--sub)}
.link{border:0;background:none;color:var(--blue);font-size:.82rem;font-weight:500;cursor:pointer;padding:2px 0;text-transform:none;letter-spacing:0}
.link.red{color:var(--red)}
.group{background:var(--card);border-radius:14px;overflow:hidden;margin-bottom:18px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
.row{display:flex;align-items:center;justify-content:space-between;padding:13px 16px;gap:12px;border-bottom:.5px solid var(--sep);font-size:.96rem}
.row:last-child{border-bottom:0}
.tap{cursor:pointer}.tap:active{background:var(--inp)}
.left{display:flex;align-items:center;gap:10px;min-width:0}
.name{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:500}
.sub{font-size:.8rem;color:var(--sub)}
.icons{display:flex;align-items:center;gap:8px;color:var(--sub);flex-shrink:0}
.tag{font-size:.7rem;padding:2px 7px;border-radius:6px;background:var(--inp);color:var(--sub);font-weight:600}
.sheet{background:var(--card);border-radius:14px;padding:16px;margin-bottom:18px;box-shadow:0 4px 18px rgba(0,0,0,.08);display:none}
.sheet.open{display:block}
.sheet-h{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px}
.sheet-t{font-weight:700;font-size:1rem}
.field{margin-bottom:10px}
.field label{display:block;font-size:.78rem;color:var(--sub);margin:0 0 5px 2px}
.inp-wrap{position:relative;display:flex;align-items:center}
input[type=text],input[type=password]{width:100%;border:1px solid var(--sep);background:var(--inp);color:var(--fg);border-radius:10px;padding:11px 13px;font-size:1rem;outline:none;font-family:inherit}
input:focus{border-color:var(--blue)}
.eye{position:absolute;right:10px;border:0;background:none;color:var(--blue);font-size:.8rem;font-weight:600;cursor:pointer;padding:4px}
.btn{width:100%;border:0;border-radius:11px;padding:12px;font-size:.98rem;font-weight:600;background:var(--blue);color:#fff;cursor:pointer;transition:.15s}
.btn:active{opacity:.8}.btn.warn{background:var(--orange)}.btn.ok{background:var(--green)}.btn.ghost{background:var(--inp);color:var(--fg)}.btn.red{background:var(--red)}
.msg{font-size:.85rem;margin-top:10px;text-align:center;min-height:1.1em;color:var(--blue);font-weight:500}
.banner{display:none;background:var(--card);border:1px solid var(--green);border-radius:14px;padding:12px 14px;margin-bottom:16px;align-items:center;justify-content:space-between;gap:10px;font-size:.88rem}
.stats{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:18px}
.stat{background:var(--card);border-radius:14px;padding:14px 16px}
.stat-v{font-size:1.5rem;font-weight:700;letter-spacing:-.02em}.stat-l{font-size:.78rem;color:var(--sub);margin-top:2px}
.sw{position:relative;width:46px;height:28px;flex-shrink:0}
.sw input{opacity:0;width:0;height:0}
.sl{position:absolute;inset:0;background:var(--sep);border-radius:999px;cursor:pointer;transition:.2s}
.sl:before{content:"";position:absolute;width:24px;height:24px;left:2px;top:2px;background:#fff;border-radius:50%;box-shadow:0 1px 3px rgba(0,0,0,.25);transition:.2s}
.sw input:checked+.sl{background:var(--green)}.sw input:checked+.sl:before{transform:translateX(18px)}
.hide{display:none!important}
.foot{text-align:center;font-size:.75rem;color:var(--sub);margin-top:8px}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div class="logo">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>
    </div>
    <h1>ESP32-S3 NoAds</h1>
    <div class="pill"><span class="dot" id="sDot"></span><span id="sPill">Verifica stato...</span></div>
  </div>

  <div class="banner" id="otaBanner">
    <div><strong>Aggiornamento pronto</strong> <span id="otaVer" class="sub"></span></div>
    <button class="btn ok" style="width:auto;padding:7px 12px;font-size:.82rem" onclick="rebootNow()">Installa</button>
  </div>

  <div class="seg">
    <button id="tWifi" class="on" onclick="tab('wifi')">Wi-Fi</button>
    <button id="tProt" onclick="tab('prot')">Protezione</button>
    <button id="tOpt" onclick="tab('opt')">Opzioni</button>
  </div>

  <div id="pWifi">
    <div class="group hide" id="curCard">
      <div class="row">
        <div class="left">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="var(--green)" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
          <div style="min-width:0"><div class="name" id="curSsid">--</div><div class="sub" id="curMeta">Connesso</div></div>
        </div>
        <span class="tag" style="color:var(--green)">Attiva</span>
      </div>
    </div>

    <div class="sheet" id="connSheet">
      <div class="sheet-h">
        <span class="sheet-t" id="shTitle">Connetti al Wi-Fi</span>
        <button class="link" onclick="closeSheet()">Annulla</button>
      </div>
      <div class="field" id="fSsid"><label>Nome rete (SSID)</label><input type="text" id="netSsid" placeholder="Nome Wi-Fi" autocomplete="off"></div>
      <div class="field hide" id="fEap"><label>Username istituzionale (eduroam)</label><input type="text" id="netEap" placeholder="nome@universita.it" autocomplete="off"></div>
      <div class="field" id="fPass">
        <label>Password</label>
        <div class="inp-wrap">
          <input type="password" id="netPass" placeholder="Inserisci password" onkeydown="if(event.key==='Enter')connectNow()">
          <button type="button" class="eye" id="btnEye" onclick="toggleEye()">Mostra</button>
        </div>
      </div>
      <button class="btn" id="btnConn" onclick="connectNow()">Connetti</button>
      <div class="msg" id="connMsg"></div>
    </div>

    <div class="sec"><span>Scegli una rete</span><button class="link" id="btnScan" onclick="scanWifi(true)">Aggiorna</button></div>
    <div class="group" id="scanList"><div class="row"><span class="sub">Ricerca reti Wi-Fi vicine...</span></div></div>

    <div id="savedWrap" class="hide">
      <div class="sec"><span>Reti ricordate</span></div>
      <div class="group" id="savedNets"></div>
    </div>
  </div>

  <div id="pProt" class="hide">
    <div class="stats">
      <div class="stat"><div class="stat-v" style="color:var(--blue)" id="qBlk">0</div><div class="stat-l">Pubblicita bloccate</div></div>
      <div class="stat"><div class="stat-v" id="qPct">0%</div><div class="stat-l">Traffico filtrato</div></div>
      <div class="stat"><div class="stat-v" id="qTot">0</div><div class="stat-l">Query DNS</div></div>
      <div class="stat"><div class="stat-v" style="color:var(--green)" id="domCnt">0</div><div class="stat-l">Domini protetti</div></div>
    </div>

    <div class="sec"><span>Controlli rapidi</span></div>
    <div class="group">
      <div class="row tap" onclick="togglePause()">
        <div><div class="name" id="pTitle">Pausa filtro 10 min</div><div class="sub" id="pSub">Disattiva temporaneamente il blocco</div></div>
        <span class="link" id="pAct">Pausa</span>
      </div>
      <div class="row tap" onclick="triggerUpdate()">
        <div><div class="name">Aggiorna liste</div><div class="sub" id="updState">Pronto</div></div>
        <span class="link">Verifica</span>
      </div>
    </div>

    <div class="sec"><span>Whitelist (siti sempre consentiti)</span></div>
    <div class="group">
      <div class="row" style="gap:8px">
        <input type="text" id="wlInput" placeholder="es. raiplay.it" onkeydown="if(event.key==='Enter')addWl()">
        <button class="btn" style="width:auto;padding:10px 16px" onclick="addWl()">Aggiungi</button>
      </div>
      <div id="wlList"></div>
    </div>
  </div>

  <div id="pOpt" class="hide">
    <div class="sec"><span>Interfacce</span></div>
    <div class="group">
      <div class="row"><div><div class="name">Hotspot Wi-Fi (Casa_NoAds)</div><div class="sub">192.168.4.1</div></div><label class="sw"><input type="checkbox" id="enAp"><span class="sl"></span></label></div>
      <div class="row"><div><div class="name">Scheda di rete USB-C</div><div class="sub">192.168.5.1 (cavo PC / Mac)</div></div><label class="sw"><input type="checkbox" id="enUsb"><span class="sl"></span></label></div>
      <div class="row"><div><div class="name">Aggiornamento OTA notturno</div><div class="sub">Riavvia solo a rete inattiva</div></div><label class="sw"><input type="checkbox" id="otaIdle"><span class="sl"></span></label></div>
    </div>
    <div class="sec"><span>Cloud Updater</span></div>
    <div class="group" style="padding:14px 16px">
      <div class="field"><label>URL manifest.json</label><input type="text" id="manUrl"></div>
      <button class="btn" onclick="saveCfg()">Salva impostazioni</button>
      <div class="msg" id="optMsg"></div>
    </div>
    <button class="btn ghost" style="color:var(--red)" onclick="rebootNow()">Riavvia ESP32-S3</button>
  </div>

  <div class="foot" id="verFoot">ESP32-S3 NoAds</div>
</div>
<script>
let paused=false,curSsid='',selectedOpen=false,selectedEnt=false;
const $=id=>document.getElementById(id);
const esc=s=>String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(p,o){const r=await fetch(p,o);return r.json();}
function tab(t){
  ['wifi','prot','opt'].forEach(k=>{
    $('p'+k[0].toUpperCase()+k.slice(1)).classList.toggle('hide',k!==t);
    $('t'+k[0].toUpperCase()+k.slice(1)).classList.toggle('on',k===t);
  });
}
function wifiSvg(rssi){
  const l=rssi>-60?3:(rssi>-75?2:1);
  return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path opacity="${l>=3?1:.25}" d="M5 12.55a11 11 0 0 1 14.08 0"/><path opacity="${l>=2?1:.25}" d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1" fill="currentColor"/></svg>`;
}
const lockSvg='<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';
async function refreshStatus(){
  try{
    const s=await api('/api/status');
    curSsid=s.sta_connected?s.sta_ssid:'';
    const dot=$('sDot'),pill=$('sPill');
    const sync=s.updater_state&&(s.updater_state.includes('Download')||s.updater_state.includes('Controllo'));
    dot.className='dot'+(sync?' sync':(s.sta_connected?' ok':''));
    if(sync){pill.textContent=s.updater_state;}
    else if(s.sta_connected){pill.textContent='Online · '+(s.domain_count?Math.round(s.domain_count/1000)+'k filtri':'attivo');}
    else{pill.textContent='Configura Wi-Fi';}
    $('curCard').classList.toggle('hide',!s.sta_connected);
    if(s.sta_connected){
      $('curSsid').textContent=s.sta_ssid;
      $('curMeta').textContent='IP '+s.sta_ip+(s.usb_ncm?' · USB pronto':'');
      if($('connMsg').textContent.includes('Connessione')){$('connMsg').style.color='var(--green)';$('connMsg').textContent='Connesso! Ora navighi senza pubblicita.';setTimeout(closeSheet,2500);}
    }
    $('qTot').textContent=s.total_queries;
    $('qBlk').textContent=s.blocked_queries;
    $('qPct').textContent=(s.total_queries?((s.blocked_queries*100)/s.total_queries).toFixed(1):'0.0')+'%';
    $('domCnt').textContent=s.domain_count.toLocaleString('it-IT');
    $('updState').textContent=s.updater_state||'Pronto';
    paused=s.paused;
    $('pTitle').textContent=paused?('Filtro in pausa ('+s.pause_remaining_sec+'s)'):'Pausa filtro 10 min';
    $('pAct').textContent=paused?'Riprendi':'Pausa';
    $('pAct').style.color=paused?'var(--orange)':'var(--blue)';
    $('otaBanner').style.display=s.ota_pending_reboot?'flex':'none';
    if(s.ota_pending_reboot)$('otaVer').textContent='v'+s.pending_firmware_version;
    $('verFoot').textContent='ESP32-S3 NoAds · v'+s.firmware_version+(s.blocklist_version?' · Lista '+s.blocklist_version:'');
  }catch(e){}
}
async function scanWifi(force){
  const b=$('btnScan');b.textContent='Ricerca...';b.disabled=true;
  try{
    const d=await api('/api/scan'+(force?'?refresh=1':''));
    const nets=d.networks||[];
    let h=nets.map((n,i)=>`<div class="row tap" data-i="${i}"><div class="left"><span class="name">${esc(n.ssid)}</span>${n.enterprise?'<span class="tag">eduroam</span>':''}</div><div class="icons">${n.open?'':lockSvg}${wifiSvg(n.rssi)}</div></div>`).join('');
    h+=`<div class="row tap" onclick="openManual()"><span style="color:var(--blue);font-weight:500">Altra rete / eduroam...</span></div>`;
    $('scanList').innerHTML=h;
    $('scanList').querySelectorAll('[data-i]').forEach(el=>{
      el.onclick=()=>{const n=nets[+el.dataset.i];openSheet(n.ssid,n.open,n.enterprise);};
    });
  }finally{b.textContent='Aggiorna';b.disabled=false;}
}
function openSheet(ssid,isOpen,isEnt){
  selectedOpen=!!isOpen;selectedEnt=!!isEnt;
  $('shTitle').textContent=ssid;
  $('netSsid').value=ssid;$('netPass').value='';$('netEap').value='';$('connMsg').textContent='';
  $('fSsid').classList.add('hide');
  $('fEap').classList.toggle('hide',!isEnt);
  $('fPass').classList.toggle('hide',isOpen&&!isEnt);
  $('connSheet').classList.add('open');
  if(isEnt)$('netEap').focus();else if(!isOpen)$('netPass').focus();
  $('connSheet').scrollIntoView({behavior:'smooth',block:'nearest'});
}
function openManual(){
  selectedOpen=false;selectedEnt=true;
  $('shTitle').textContent='Altra rete Wi-Fi';
  $('netSsid').value='';$('netPass').value='';$('netEap').value='';$('connMsg').textContent='';
  $('fSsid').classList.remove('hide');$('fEap').classList.remove('hide');$('fPass').classList.remove('hide');
  $('connSheet').classList.add('open');$('netSsid').focus();
}
function closeSheet(){$('connSheet').classList.remove('open');}
function toggleEye(){const i=$('netPass');const s=i.type==='password';i.type=s?'text':'password';$('btnEye').textContent=s?'Nascondi':'Mostra';}
async function connectNow(){
  const ssid=$('netSsid').value.trim(),m=$('connMsg');
  if(!ssid){m.style.color='var(--orange)';m.textContent='Inserisci il nome della rete';return;}
  m.style.color='var(--blue)';m.textContent='Connessione a '+ssid+'...';
  await api('/api/networks',{method:'POST',body:JSON.stringify({ssid,pass:$('netPass').value,eap_user:$('netEap').value.trim()})});
  $('netPass').value='';
  refreshSavedNets();
}
async function refreshSavedNets(){
  const d=await api('/api/networks'),nets=d.networks||[];
  $('savedWrap').classList.toggle('hide',!nets.length);
  $('savedNets').innerHTML=nets.map(n=>`<div class="row"><div class="left"><span class="name">${esc(n.ssid)}</span>${n.eap_user?'<span class="tag">'+esc(n.eap_user)+'</span>':''}</div><button class="link red" onclick="delNet('${encodeURIComponent(n.ssid)}')">Dimentica</button></div>`).join('');
}
async function delNet(enc){await api('/api/networks?ssid='+enc,{method:'DELETE'});refreshSavedNets();}
async function refreshWl(){
  const d=await api('/api/whitelist'),doms=d.domains||[];
  $('wlList').innerHTML=doms.map(x=>`<div class="row"><span class="name">${esc(x)}</span><button class="link red" onclick="delWl('${encodeURIComponent(x)}')">Rimuovi</button></div>`).join('')||'<div class="row"><span class="sub">Nessun dominio escluso</span></div>';
}
async function loadCfg(){
  const c=await api('/api/config');
  $('manUrl').value=c.manifest_url||'';$('enAp').checked=!!c.enable_wifi_ap;$('enUsb').checked=!!c.enable_usb_ncm;$('otaIdle').checked=!!c.auto_ota_reboot_on_idle;
}
async function togglePause(){await api('/api/pause',{method:'POST',body:JSON.stringify({seconds:paused?0:600})});refreshStatus();}
async function triggerUpdate(){await api('/api/update',{method:'POST'});refreshStatus();}
async function addWl(){const v=$('wlInput').value.trim();if(!v)return;await api('/api/whitelist',{method:'POST',body:JSON.stringify({domain:v})});$('wlInput').value='';refreshWl();}
async function delWl(enc){await api('/api/whitelist?domain='+enc,{method:'DELETE'});refreshWl();}
async function saveCfg(){
  await api('/api/config',{method:'POST',body:JSON.stringify({manifest_url:$('manUrl').value.trim(),enable_wifi_ap:$('enAp').checked,enable_usb_ncm:$('enUsb').checked,auto_ota_reboot_on_idle:$('otaIdle').checked})});
  $('optMsg').style.color='var(--green)';$('optMsg').textContent='Impostazioni salvate';
}
async function rebootNow(){
  $('optMsg').style.color='var(--orange)';$('optMsg').textContent='Riavvio in corso...';
  await api('/api/reboot',{method:'POST'});
}
loadCfg();refreshStatus();refreshSavedNets();refreshWl();scanWifi(false);setInterval(refreshStatus,2500);
</script>
</body>
</html>)HTML";

struct WebCtx {
    ConfigStore* cfg;
    BlocklistEngine* eng;
    NetManager* net;
    Updater* upd;
};

static std::string get_host_header(httpd_req_t* req) {
    size_t len = httpd_req_get_hdr_value_len(req, "Host");
    if (len == 0 || len > 128) return "";
    std::string host(len, '\0');
    if (httpd_req_get_hdr_value_str(req, "Host", host.data(), len + 1) == ESP_OK) {
        return host;
    }
    return "";
}

static const char* portal_url_for_req(httpd_req_t* req) {
    std::string host = get_host_header(req);
    if (host.find("192.168.5.") != std::string::npos) {
        return "http://192.168.5.1/";
    }
    return "http://192.168.4.1/";
}

static esp_err_t send_portal_redirect(httpd_req_t* req) {
    const char* loc = portal_url_for_req(req);
    httpd_resp_set_status(req, "302 Found");
    httpd_resp_set_hdr(req, "Location", loc);
    httpd_resp_set_hdr(req, "Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
    httpd_resp_set_hdr(req, "Pragma", "no-cache");
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    if (req->method == HTTP_HEAD) {
        return httpd_resp_send(req, nullptr, 0);
    }
    std::string body = std::string("<!doctype html><html><head><meta http-equiv=\"refresh\" content=\"0;url=") +
                       loc + "\"></head><body><a href=\"" + loc + "\">Configura AdBlocker</a></body></html>";
    return httpd_resp_sendstr(req, body.c_str());
}

static std::string read_req_body(httpd_req_t* req) {
    std::string body;
    if (req->content_len <= 0 || req->content_len > 2048) return body;
    body.resize(req->content_len);
    int received = httpd_req_recv(req, body.data(), req->content_len);
    if (received <= 0) body.clear();
    return body;
}

static esp_err_t send_json(httpd_req_t* req, cJSON* obj) {
    char* raw = cJSON_PrintUnformatted(obj);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    esp_err_t res = httpd_resp_sendstr(req, raw ? raw : "{}");
    if (raw) cJSON_free(raw);
    cJSON_Delete(obj);
    return res;
}

static esp_err_t handle_root(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    std::string host = get_host_header(req);
    // If accessed via a captive-portal probe hostname (not our IP/mDNS), redirect to our IP
    if (!ctx->net->is_online() && !host.empty() &&
        host != "192.168.4.1" && host != "192.168.5.1" && host != "noads.local") {
        ESP_LOGI(TAG, "Root redirect from probe Host=%s", host.c_str());
        return send_portal_redirect(req);
    }
    if (!ctx->net->is_online()) {
        ESP_LOGI(TAG, "Serving setup UI (Host=%s)", host.c_str());
    }
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, INDEX_HTML, HTTPD_RESP_USE_STRLEN);
}

// RFC 8910 / RFC 8908 Captive Portal API (Android 11–15, iOS 14–18, macOS)
static esp_err_t handle_capport(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    httpd_resp_set_type(req, "application/captive+json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    const char* portal = portal_url_for_req(req);
    if (!ctx->net->is_online()) {
        std::string body = std::string("{\"captive\":true,\"user-portal-url\":\"") + portal +
                           "\",\"venue-info-url\":\"" + portal + "\"}";
        ESP_LOGI(TAG, "RFC 8910 /capport -> captive=true (%s)", portal);
        return httpd_resp_sendstr(req, body.c_str());
    }
    return httpd_resp_sendstr(req, "{\"captive\":false}");
}

// Android /generate_204 & /gen_204
static esp_err_t handle_android_probe(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    if (!ctx->net->is_online()) {
        ESP_LOGI(TAG, "Captive portal probe (Android): %s -> 302", req->uri);
        return send_portal_redirect(req);
    }
    httpd_resp_set_status(req, "204 No Content");
    return httpd_resp_send(req, nullptr, 0);
}

// Apple iOS / macOS /hotspot-detect.html & /library/test/success.html
static esp_err_t handle_apple_probe(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    if (!ctx->net->is_online()) {
        ESP_LOGI(TAG, "Captive portal probe (Apple): %s -> 302", req->uri);
        return send_portal_redirect(req);
    }
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_sendstr(req, "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>");
}

// Windows 10/11 /connecttest.txt, /ncsi.txt, /redirect
static esp_err_t handle_windows_probe(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    if (!ctx->net->is_online()) {
        ESP_LOGI(TAG, "Captive portal probe (Windows): %s -> 302", req->uri);
        return send_portal_redirect(req);
    }
    httpd_resp_set_type(req, "text/plain");
    return httpd_resp_sendstr(req, "Microsoft Connect Test");
}

static esp_err_t handle_favicon(httpd_req_t* req) {
    httpd_resp_set_status(req, "204 No Content");
    return httpd_resp_send(req, nullptr, 0);
}

static esp_err_t handle_captive_404(httpd_req_t* req, httpd_err_code_t err) {
    (void)err;
    ESP_LOGI(TAG, "Captive 404 redirect: %s (Host=%s)", req->uri, get_host_header(req).c_str());
    return send_portal_redirect(req);
}

static esp_err_t handle_status(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    auto st = ctx->eng->get_stats();
    auto ns = ctx->net->get_status();
    auto us = ctx->upd->get_status();

    cJSON* j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "firmware_version", APP_VERSION);
    cJSON_AddStringToObject(j, "blocklist_version", us.blocklist_version.c_str());
    cJSON_AddNumberToObject(j, "domain_count", st.domain_count);
    cJSON_AddNumberToObject(j, "total_queries", static_cast<double>(st.total_queries));
    cJSON_AddNumberToObject(j, "blocked_queries", static_cast<double>(st.blocked_queries));
    cJSON_AddNumberToObject(j, "cache_hits", static_cast<double>(st.cache_hits));
    cJSON_AddBoolToObject(j, "paused", st.paused);
    cJSON_AddNumberToObject(j, "pause_remaining_sec", st.pause_remaining_sec);
    cJSON_AddBoolToObject(j, "sta_connected", ns.sta_connected);
    cJSON_AddStringToObject(j, "sta_ssid", ns.sta_ssid.c_str());
    cJSON_AddStringToObject(j, "sta_ip", ns.sta_ip.c_str());
    cJSON_AddBoolToObject(j, "ap_active", ns.ap_active);
    cJSON_AddBoolToObject(j, "usb_ncm", ns.usb_ncm_active);
    cJSON_AddStringToObject(j, "updater_state", us.state_text.c_str());
    cJSON_AddBoolToObject(j, "ota_pending_reboot", us.ota_pending_reboot);
    cJSON_AddStringToObject(j, "pending_firmware_version", us.pending_firmware_version.c_str());
    return send_json(req, j);
}

static esp_err_t handle_scan(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    char query[64] = {0};
    bool force_refresh = false;
    if (httpd_req_get_url_query_str(req, query, sizeof(query)) == ESP_OK) {
        if (std::strstr(query, "refresh=1") != nullptr) force_refresh = true;
    }
    auto nets = ctx->net->scan_networks(force_refresh);
    cJSON* out = cJSON_CreateObject();
    cJSON* arr = cJSON_AddArrayToObject(out, "networks");
    for (const auto& n : nets) {
        cJSON* item = cJSON_CreateObject();
        cJSON_AddStringToObject(item, "ssid", n.ssid.c_str());
        cJSON_AddNumberToObject(item, "rssi", n.rssi);
        cJSON_AddBoolToObject(item, "open", n.open);
        cJSON_AddBoolToObject(item, "enterprise", n.enterprise);
        cJSON_AddItemToArray(arr, item);
    }
    return send_json(req, out);
}

static esp_err_t handle_networks_get(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    cJSON* out = cJSON_CreateObject();
    cJSON* arr = cJSON_AddArrayToObject(out, "networks");
    for (const auto& n : ctx->cfg->get_saved_networks()) {
        cJSON* item = cJSON_CreateObject();
        cJSON_AddStringToObject(item, "ssid", n.ssid.c_str());
        cJSON_AddStringToObject(item, "eap_user", n.eap_user.c_str());
        cJSON_AddItemToArray(arr, item);
    }
    return send_json(req, out);
}

static esp_err_t handle_networks_post(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    auto body = read_req_body(req);
    bool ok = false;
    if (cJSON* j = cJSON_Parse(body.c_str())) {
        const char* ssid = cJSON_GetStringValue(cJSON_GetObjectItem(j, "ssid"));
        const char* pass = cJSON_GetStringValue(cJSON_GetObjectItem(j, "pass"));
        const char* eap = cJSON_GetStringValue(cJSON_GetObjectItem(j, "eap_user"));
        if (ssid && ssid[0] != '\0') {
            SavedWifiNetwork net{ssid, pass ? pass : "", eap ? eap : ""};
            ok = ctx->cfg->upsert_saved_network(net);
            if (ok) {
                ctx->net->connect_to_network(net);
            }
        }
        cJSON_Delete(j);
    }
    cJSON* out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", ok);
    return send_json(req, out);
}

static esp_err_t handle_networks_delete(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    char query[256] = {0};
    char ssid[96] = {0};
    bool ok = false;
    if (httpd_req_get_url_query_str(req, query, sizeof(query)) == ESP_OK &&
        httpd_query_key_value(query, "ssid", ssid, sizeof(ssid)) == ESP_OK) {
        std::string decoded;
        for (size_t i = 0; ssid[i] != '\0'; ++i) {
            if (ssid[i] == '%' && ssid[i + 1] && ssid[i + 2]) {
                char hex[3] = {ssid[i + 1], ssid[i + 2], '\0'};
                decoded.push_back(static_cast<char>(std::strtol(hex, nullptr, 16)));
                i += 2;
            } else if (ssid[i] == '+') {
                decoded.push_back(' ');
            } else {
                decoded.push_back(ssid[i]);
            }
        }
        ok = ctx->cfg->remove_saved_network(decoded);
    }
    cJSON* out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", ok);
    return send_json(req, out);
}

static esp_err_t handle_pause(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    auto body = read_req_body(req);
    uint32_t seconds = 600;
    if (cJSON* j = cJSON_Parse(body.c_str())) {
        cJSON* s = cJSON_GetObjectItem(j, "seconds");
        if (cJSON_IsNumber(s)) seconds = static_cast<uint32_t>(s->valuedouble);
        cJSON_Delete(j);
    }
    ctx->eng->pause_for_seconds(seconds);
    cJSON* out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", true);
    return send_json(req, out);
}

static esp_err_t handle_update(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    ctx->upd->trigger_manual_check();
    cJSON* out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", true);
    return send_json(req, out);
}

static esp_err_t handle_reboot(httpd_req_t* req) {
    cJSON* out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", true);
    send_json(req, out);
    vTaskDelay(pdMS_TO_TICKS(300));
    esp_restart();
    return ESP_OK;
}

static esp_err_t handle_wl_get(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    cJSON* out = cJSON_CreateObject();
    cJSON* arr = cJSON_AddArrayToObject(out, "domains");
    for (const auto& d : ctx->cfg->get_whitelist()) {
        cJSON_AddItemToArray(arr, cJSON_CreateString(d.c_str()));
    }
    return send_json(req, out);
}

static esp_err_t handle_wl_post(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    auto body = read_req_body(req);
    bool ok = false;
    if (cJSON* j = cJSON_Parse(body.c_str())) {
        const char* dom = cJSON_GetStringValue(cJSON_GetObjectItem(j, "domain"));
        if (dom) {
            ok = ctx->cfg->add_whitelist_domain(dom);
            if (ok) ctx->eng->set_whitelist(ctx->cfg->get_whitelist());
        }
        cJSON_Delete(j);
    }
    cJSON* out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", ok);
    return send_json(req, out);
}

static esp_err_t handle_wl_delete(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    char query[256] = {0};
    char domain[128] = {0};
    bool ok = false;
    if (httpd_req_get_url_query_str(req, query, sizeof(query)) == ESP_OK &&
        httpd_query_key_value(query, "domain", domain, sizeof(domain)) == ESP_OK) {
        ok = ctx->cfg->remove_whitelist_domain(domain);
        if (ok) ctx->eng->set_whitelist(ctx->cfg->get_whitelist());
    }
    cJSON* out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", ok);
    return send_json(req, out);
}

static esp_err_t handle_cfg_get(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    auto cfg = ctx->cfg->get_config();
    cJSON* out = cJSON_CreateObject();
    cJSON_AddStringToObject(out, "ap_ssid", cfg.ap_ssid.c_str());
    cJSON_AddStringToObject(out, "manifest_url", cfg.manifest_url.c_str());
    cJSON_AddBoolToObject(out, "enable_wifi_ap", cfg.enable_wifi_ap);
    cJSON_AddBoolToObject(out, "enable_usb_ncm", cfg.enable_usb_ncm);
    cJSON_AddBoolToObject(out, "auto_ota_reboot_on_idle", cfg.auto_ota_reboot_on_idle);
    return send_json(req, out);
}

static esp_err_t handle_cfg_post(httpd_req_t* req) {
    auto* ctx = static_cast<WebCtx*>(req->user_ctx);
    auto body = read_req_body(req);
    auto cfg = ctx->cfg->get_config();
    bool ok = false;
    if (cJSON* j = cJSON_Parse(body.c_str())) {
        if (const char* v = cJSON_GetStringValue(cJSON_GetObjectItem(j, "manifest_url"))) cfg.manifest_url = v;
        if (cJSON* b = cJSON_GetObjectItem(j, "enable_wifi_ap")) cfg.enable_wifi_ap = cJSON_IsTrue(b);
        if (cJSON* b = cJSON_GetObjectItem(j, "enable_usb_ncm")) cfg.enable_usb_ncm = cJSON_IsTrue(b);
        if (cJSON* b = cJSON_GetObjectItem(j, "auto_ota_reboot_on_idle")) cfg.auto_ota_reboot_on_idle = cJSON_IsTrue(b);
        cJSON_Delete(j);
        ok = ctx->cfg->save_config(cfg);
    }
    cJSON* out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", ok);
    return send_json(req, out);
}

WebServer::WebServer(ConfigStore& cfg_store, BlocklistEngine& engine, NetManager& net, Updater& updater)
    : cfg_store_(cfg_store), engine_(engine), net_(net), updater_(updater) {}

bool WebServer::start() {
    // Silence noisy httpd warnings from captive-portal probe traffic (per ESP-IDF captive_portal example)
    esp_log_level_set("httpd_uri", ESP_LOG_ERROR);
    esp_log_level_set("httpd_txrx", ESP_LOG_ERROR);
    esp_log_level_set("httpd_parse", ESP_LOG_ERROR);

    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.max_uri_handlers = 30;
    config.max_open_sockets = 10;
    config.lru_purge_enable = true;
    config.stack_size = 8192;

    httpd_handle_t srv = nullptr;
    if (httpd_start(&srv, &config) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to start HTTP server");
        return false;
    }

    static WebCtx ctx{&cfg_store_, &engine_, &net_, &updater_};

    const httpd_uri_t routes[] = {
        {"/", HTTP_GET, handle_root, &ctx},
        {"/favicon.ico", HTTP_GET, handle_favicon, &ctx},
        // RFC 8910 Captive Portal API
        {"/capport", HTTP_GET, handle_capport, &ctx},
        // Legacy & vendor OS Captive Portal probes (Android/Xiaomi/Huawei/Apple/Windows/Firefox)
        {"/generate_204", HTTP_GET, handle_android_probe, &ctx},
        {"/generate_204", HTTP_HEAD, handle_android_probe, &ctx},
        {"/gen_204", HTTP_GET, handle_android_probe, &ctx},
        {"/generate204", HTTP_GET, handle_android_probe, &ctx},
        {"/hotspot-detect.html", HTTP_GET, handle_apple_probe, &ctx},
        {"/hotspot-detect.html", HTTP_HEAD, handle_apple_probe, &ctx},
        {"/library/test/success.html", HTTP_GET, handle_apple_probe, &ctx},
        {"/connecttest.txt", HTTP_GET, handle_windows_probe, &ctx},
        {"/ncsi.txt", HTTP_GET, handle_windows_probe, &ctx},
        {"/redirect", HTTP_GET, handle_windows_probe, &ctx},
        {"/canonical.html", HTTP_GET, handle_android_probe, &ctx},
        {"/success.txt", HTTP_GET, handle_android_probe, &ctx},
        // Dashboard REST API
        {"/api/status", HTTP_GET, handle_status, &ctx},
        {"/api/scan", HTTP_GET, handle_scan, &ctx},
        {"/api/networks", HTTP_GET, handle_networks_get, &ctx},
        {"/api/networks", HTTP_POST, handle_networks_post, &ctx},
        {"/api/networks", HTTP_DELETE, handle_networks_delete, &ctx},
        {"/api/pause", HTTP_POST, handle_pause, &ctx},
        {"/api/update", HTTP_POST, handle_update, &ctx},
        {"/api/reboot", HTTP_POST, handle_reboot, &ctx},
        {"/api/whitelist", HTTP_GET, handle_wl_get, &ctx},
        {"/api/whitelist", HTTP_POST, handle_wl_post, &ctx},
        {"/api/whitelist", HTTP_DELETE, handle_wl_delete, &ctx},
        {"/api/config", HTTP_GET, handle_cfg_get, &ctx},
        {"/api/config", HTTP_POST, handle_cfg_post, &ctx},
    };
    for (const auto& r : routes) {
        httpd_register_uri_handler(srv, &r);
    }

    httpd_register_err_handler(srv, HTTPD_404_NOT_FOUND, handle_captive_404);

    server_handle_ = srv;
    ESP_LOGI(TAG, "Web UI + RFC 8910 Captive Portal active on http://192.168.4.1, http://192.168.5.1, http://noads.local");
    return true;
}
