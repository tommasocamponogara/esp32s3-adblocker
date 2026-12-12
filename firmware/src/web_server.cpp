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
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ESP32-S3 Universal AdBlocker</title>
<style>
:root{--bg:#0f172a;--card:#1e293b;--fg:#e2e8f0;--muted:#94a3b8;--acc:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--err:#ef4444}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg);padding:16px}
.wrap{max-width:760px;margin:0 auto}h1{font-size:1.35rem;margin:0 0 12px;display:flex;align-items:center;justify-content:space-between}
.badge{font-size:.75rem;padding:4px 8px;border-radius:999px;background:#334155;color:var(--acc)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:14px}
.card{background:var(--card);border-radius:12px;padding:14px;margin-bottom:14px;border:1px solid #334155}
.stat-v{font-size:1.6rem;font-weight:700;color:var(--acc)}.stat-l{font-size:.8rem;color:var(--muted)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
button{background:var(--acc);color:#0f172a;border:0;border-radius:8px;padding:9px 14px;font-weight:600;cursor:pointer}
button.warn{background:var(--warn)}button.ok{background:var(--ok)}button.ghost{background:#334155;color:var(--fg)}
input[type=text],input[type=password]{background:#0f172a;color:var(--fg);border:1px solid #475569;border-radius:8px;padding:8px 10px;width:100%}
label{display:block;font-size:.8rem;color:var(--muted);margin:8px 0 4px}
.ota-banner{display:none;background:#14532d;border:1px solid var(--ok);padding:12px;border-radius:10px;margin-bottom:14px;align-items:center;justify-content:space-between;gap:10px}
.wl-item{display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid #334155;font-size:.9rem}
</style>
</head>
<body>
<div class="wrap">
  <h1>ESP32-S3 Universal AdBlocker <span class="badge" id="ver">v--</span></h1>

  <div class="ota-banner" id="otaBanner">
    <div><strong>Aggiornamento firmware pronto:</strong> <span id="otaVer"></span> (scaricato in background senza interruzioni)</div>
    <button class="ok" onclick="rebootNow()">Riavvia e applica</button>
  </div>

  <div class="grid">
    <div class="card"><div class="stat-v" id="qTot">0</div><div class="stat-l">Query DNS totali</div></div>
    <div class="card"><div class="stat-v" id="qBlk">0</div><div class="stat-l">Pubblicita bloccate (<span id="qPct">0%</span>)</div></div>
    <div class="card"><div class="stat-v" id="domCnt">0</div><div class="stat-l">Domini in PSRAM</div></div>
    <div class="card"><div class="stat-v" id="lruHit">0</div><div class="stat-l">Cache LRU hit</div></div>
  </div>

  <div class="card">
    <div class="row" style="justify-content:space-between;margin-bottom:10px">
      <div><strong>Stato:</strong> <span id="updState">...</span> &middot; <span id="netState">...</span></div>
    </div>
    <div class="row">
      <button class="warn" id="btnPause" onclick="togglePause()">Pausa filtro 10 min</button>
      <button onclick="triggerUpdate()">Aggiorna liste / OTA ora</button>
      <button class="ghost" onclick="refreshAll()">Aggiorna vista</button>
    </div>
  </div>

  <div class="card">
    <h3 style="margin:0 0 8px">Whitelist locale</h3>
    <div class="row">
      <input type="text" id="wlInput" placeholder="es. raiplay.it" style="flex:1">
      <button onclick="addWl()">Aggiungi</button>
    </div>
    <div id="wlList" style="margin-top:10px"></div>
  </div>

  <div class="card">
    <h3 style="margin:0 0 8px">Configurazione Rete &amp; Aggiornamenti</h3>
    <label>Wi-Fi di casa (SSID STA)</label><input type="text" id="staSsid">
    <label>Password Wi-Fi di casa</label><input type="password" id="staPass" placeholder="(lascia vuoto per non cambiare)">
    <label>URL manifest.json (GitHub Releases)</label><input type="text" id="manUrl">
    <div class="row" style="margin-top:10px">
      <label style="margin:0"><input type="checkbox" id="enAp"> Wi-Fi AP (192.168.4.1)</label>
      <label style="margin:0"><input type="checkbox" id="enUsb"> USB-C Ethernet (192.168.5.1)</label>
      <label style="margin:0"><input type="checkbox" id="otaIdle"> Riavvio OTA automatico a rete inattiva</label>
    </div>
    <div class="row" style="margin-top:12px">
      <button class="ok" onclick="saveCfg()">Salva configurazione</button>
      <button class="ghost" onclick="rebootNow()">Riavvia dispositivo</button>
    </div>
  </div>
</div>
<script>
let paused=false;
async function api(path,opt){const r=await fetch(path,opt);return r.json();}
async function refreshStatus(){
  const s=await api('/api/status');
  document.getElementById('ver').textContent='v'+s.firmware_version+(s.blocklist_version?' · '+s.blocklist_version:'');
  document.getElementById('qTot').textContent=s.total_queries;
  document.getElementById('qBlk').textContent=s.blocked_queries;
  const pct=s.total_queries?((s.blocked_queries*100)/s.total_queries).toFixed(1):'0.0';
  document.getElementById('qPct').textContent=pct+'%';
  document.getElementById('domCnt').textContent=s.domain_count;
  document.getElementById('lruHit').textContent=s.cache_hits;
  document.getElementById('updState').textContent=s.updater_state;
  document.getElementById('netState').textContent=(s.sta_connected?('Online '+s.sta_ip):'Offline')+(s.usb_ncm?' · USB OK':'')+(s.ap_active?' · AP OK':'');
  paused=s.paused;
  document.getElementById('btnPause').textContent=paused?('Riprendi filtro ('+s.pause_remaining_sec+'s)'):'Pausa filtro 10 min';
  const b=document.getElementById('otaBanner');
  if(s.ota_pending_reboot){b.style.display='flex';document.getElementById('otaVer').textContent='v'+s.pending_firmware_version;}else{b.style.display='none';}
}
async function refreshWl(){
  const d=await api('/api/whitelist');
  const box=document.getElementById('wlList');
  box.innerHTML=(d.domains||[]).map(x=>`<div class="wl-item"><span>${x}</span><button class="ghost" onclick="delWl('${x}')">Rimuovi</button></div>`).join('')||'<div class="stat-l">Nessun dominio in whitelist</div>';
}
async function loadCfg(){
  const c=await api('/api/config');
  document.getElementById('staSsid').value=c.sta_ssid||'';
  document.getElementById('manUrl').value=c.manifest_url||'';
  document.getElementById('enAp').checked=!!c.enable_wifi_ap;
  document.getElementById('enUsb').checked=!!c.enable_usb_ncm;
  document.getElementById('otaIdle').checked=!!c.auto_ota_reboot_on_idle;
}
async function togglePause(){await api('/api/pause',{method:'POST',body:JSON.stringify({seconds:paused?0:600})});refreshStatus();}
async function triggerUpdate(){await api('/api/update',{method:'POST'});refreshStatus();}
async function addWl(){const v=document.getElementById('wlInput').value.trim();if(!v)return;await api('/api/whitelist',{method:'POST',body:JSON.stringify({domain:v})});document.getElementById('wlInput').value='';refreshWl();}
async function delWl(d){await api('/api/whitelist?domain='+encodeURIComponent(d),{method:'DELETE'});refreshWl();}
async function saveCfg(){
  const payload={sta_ssid:document.getElementById('staSsid').value.trim(),sta_pass:document.getElementById('staPass').value,manifest_url:document.getElementById('manUrl').value.trim(),enable_wifi_ap:document.getElementById('enAp').checked,enable_usb_ncm:document.getElementById('enUsb').checked,auto_ota_reboot_on_idle:document.getElementById('otaIdle').checked};
  await api('/api/config',{method:'POST',body:JSON.stringify(payload)});
  alert('Configurazione salvata. Riavvia il dispositivo per applicare le modifiche di rete.');
}
async function rebootNow(){if(confirm('Riavviare ESP32-S3 ora?')){await api('/api/reboot',{method:'POST'});}}
function refreshAll(){refreshStatus();refreshWl();}
loadCfg();refreshAll();setInterval(refreshStatus,3000);
</script>
</body>
</html>)HTML";

struct WebCtx {
    ConfigStore* cfg;
    BlocklistEngine* eng;
    NetManager* net;
    Updater* upd;
};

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
    esp_err_t res = httpd_resp_sendstr(req, raw ? raw : "{}");
    if (raw) cJSON_free(raw);
    cJSON_Delete(obj);
    return res;
}

static esp_err_t handle_root(httpd_req_t* req) {
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    return httpd_resp_send(req, INDEX_HTML, HTTPD_RESP_USE_STRLEN);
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
    cJSON_AddBoolToObject(j, "double_buffer_supported", st.double_buffer_supported);
    cJSON_AddBoolToObject(j, "sta_connected", ns.sta_connected);
    cJSON_AddStringToObject(j, "sta_ip", ns.sta_ip.c_str());
    cJSON_AddBoolToObject(j, "ap_active", ns.ap_active);
    cJSON_AddBoolToObject(j, "usb_ncm", ns.usb_ncm_active);
    cJSON_AddStringToObject(j, "updater_state", us.state_text.c_str());
    cJSON_AddBoolToObject(j, "ota_pending_reboot", us.ota_pending_reboot);
    cJSON_AddStringToObject(j, "pending_firmware_version", us.pending_firmware_version.c_str());
    return send_json(req, j);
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
    cJSON_AddStringToObject(out, "sta_ssid", cfg.sta_ssid.c_str());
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
        if (const char* v = cJSON_GetStringValue(cJSON_GetObjectItem(j, "sta_ssid"))) cfg.sta_ssid = v;
        if (const char* v = cJSON_GetStringValue(cJSON_GetObjectItem(j, "sta_pass"))) {
            if (v[0] != '\0') cfg.sta_pass = v;
        }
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
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.max_uri_handlers = 12;
    config.stack_size = 6144;

    httpd_handle_t srv = nullptr;
    if (httpd_start(&srv, &config) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to start HTTP server");
        return false;
    }

    static WebCtx ctx{&cfg_store_, &engine_, &net_, &updater_};

    const httpd_uri_t routes[] = {
        {"/", HTTP_GET, handle_root, &ctx},
        {"/api/status", HTTP_GET, handle_status, &ctx},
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

    server_handle_ = srv;
    ESP_LOGI(TAG, "Web UI active on http://192.168.4.1, http://192.168.5.1, and http://noads.local");
    return true;
}
