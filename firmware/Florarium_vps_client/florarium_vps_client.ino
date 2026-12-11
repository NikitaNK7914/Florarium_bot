#include <WiFi.h>
#include <HTTPClient.h>
#include <WebServer.h>
#include <ESPmDNS.h>
#include <Preferences.h>
#include <ArduinoOTA.h>
#include <Update.h>
#include <time.h>

#if __has_include("secrets.h")
  #include "secrets.h"
#else
  #error "Создай файл secrets.h на основе secrets.example.h и укажи Wi-Fi, IP VPS и токен!"
#endif

#define RELAY_PIN   19    // D19 -> IN реле (OUTPUT LOW = ВКЛ, INPUT = ВЫКЛ)
#define IMG_W       320
#define IMG_H       240
#define BAND_COUNT  8     // 8 полос по 30 строк
#define BAND_H      (IMG_H / BAND_COUNT)
#define BAND_BYTES  (IMG_W * BAND_H * 2)  // 19200 байт RGB565 на одну полосу

const char* NTP_1 = "ntp.msk-ix.ru";
const char* NTP_2 = "pool.ntp.org";
const char* NTP_3 = "time.google.com";

const uint32_t CFG_MAGIC = 0xF10AA003;
const unsigned long POLL_INTERVAL_MS = 5000;

struct DaySched {
  bool enabled;
  uint8_t onHour;
  uint8_t onMin;
  uint8_t offHour;
  uint8_t offMin;
};

struct Config {
  uint32_t magic;
  uint32_t cfgVer;
  int8_t utcOffset;
  uint8_t mode;       // 0=Авто, 1=Вкл, 2=Выкл
  bool perDayMode;
  DaySched daily;
  DaySched days[7];   // 0=Пн .. 6=Вс
};

Preferences prefs;
WebServer otaServer(80);
Config cfg;

bool relayState = false;
bool otaStarted = false;
int lastHttpCode = 0;

unsigned long lastPollMs  = 0;
unsigned long lastLogicMs = 0;
unsigned long lastWifiMs  = 0;
unsigned long lastNtpMs   = 0;

// ================= ЗАГЛУШКИ КАМЕРЫ (OV7670 ДОБАВИМ СЮДА ПОЗЖЕ) =================
bool camInit() {
  // TODO: генерация 10 МГц XCLK (ledc), настройка OV7670 по I2C/SCCB и I2S0 DMA
  return true;
}

bool camCaptureBand(int bandIdx, uint8_t* outRgb565, size_t len) {
  // TODO: захват полосы bandIdx (30 строк) через I2S0 DMA и упаковка в outRgb565
#if CAM_STUB_TEST_PATTERN
  static const uint16_t palette[8] = {
    0xF800, 0xFD20, 0xFFE0, 0x07E0, 0x07FF, 0x001F, 0xF81F, 0xFFFF
  };
  uint16_t c = palette[bandIdx % 8];
  uint8_t hi = (uint8_t)(c >> 8);
  uint8_t lo = (uint8_t)(c & 0xFF);
  for (size_t i = 0; i < len; i += 2) {
    outRgb565[i]     = hi;
    outRgb565[i + 1] = lo;
  }
#else
  memset(outRgb565, 0, len);
#endif
  return true;
}
// ===============================================================================

void setRelay(bool on) {
  if (on) {
    digitalWrite(RELAY_PIN, LOW);
    pinMode(RELAY_PIN, OUTPUT);
  } else {
    pinMode(RELAY_PIN, INPUT);
  }
  relayState = on;
}

void loadDefaults() {
  memset(&cfg, 0, sizeof(cfg));
  cfg.magic = CFG_MAGIC;
  cfg.cfgVer = 0;
  cfg.utcOffset = 3;
  cfg.mode = 0;
  cfg.perDayMode = false;
  cfg.daily = {true, 9, 0, 21, 0};
  for (int i = 0; i < 7; i++) {
    cfg.days[i] = {true, 9, 0, 21, 0};
  }
}

void saveConfig() {
  prefs.begin("florarium", false);
  prefs.putBytes("vcfg", &cfg, sizeof(cfg));
  prefs.end();
}

void loadConfig() {
  prefs.begin("florarium", true);
  bool ok = false;
  if (prefs.getBytesLength("vcfg") == sizeof(cfg)) {
    prefs.getBytes("vcfg", &cfg, sizeof(cfg));
    ok = (cfg.magic == CFG_MAGIC);
  }
  prefs.end();
  if (!ok) {
    loadDefaults();
    saveConfig();
  }
}

void startNtpSync() {
  configTime(cfg.utcOffset * 3600L, 0, NTP_1, NTP_2, NTP_3);
}

bool isTimeSynced() {
  time_t now;
  time(&now);
  return now > 1700000000;
}

bool evalSchedule(const struct tm& t) {
  int nowMin  = t.tm_hour * 60 + t.tm_min;
  int dayIdx  = (t.tm_wday + 6) % 7; // 0=Пн .. 6=Вс
  int prevIdx = (dayIdx + 6) % 7;

  const DaySched& today = cfg.perDayMode ? cfg.days[dayIdx]  : cfg.daily;
  const DaySched& prev  = cfg.perDayMode ? cfg.days[prevIdx] : cfg.daily;

  if (today.enabled) {
    int s = today.onHour * 60 + today.onMin;
    int e = today.offHour * 60 + today.offMin;
    if (s < e && nowMin >= s && nowMin < e) return true;
    if (s > e && nowMin >= s) return true;
  }
  if (prev.enabled) {
    int ps = prev.onHour * 60 + prev.onMin;
    int pe = prev.offHour * 60 + prev.offMin;
    if (ps > pe && nowMin < pe) return true;
  }
  return false;
}

void updateLightLogic() {
  if (cfg.mode == 1) { if (!relayState) setRelay(true);  return; }
  if (cfg.mode == 2) { if (relayState)  setRelay(false); return; }

  if (isTimeSynced()) {
    time_t now;
    struct tm t;
    time(&now);
    localtime_r(&now, &t);
    bool need = evalSchedule(t);
    if (need != relayState) {
      setRelay(need);
    }
  }
}

void parseTimeStr(const String& s, uint8_t& h, uint8_t& m) {
  int c = s.indexOf(':');
  if (c > 0) {
    int hh = s.substring(0, c).toInt();
    int mm = s.substring(c + 1).toInt();
    if (hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59) {
      h = (uint8_t)hh;
      m = (uint8_t)mm;
    }
  }
}

void parseDayLine(const String& val, DaySched& d) {
  int c1 = val.indexOf(',');
  int c2 = val.indexOf(',', c1 + 1);
  if (c1 < 0 || c2 < 0) return;
  d.enabled = (val.substring(0, c1).toInt() != 0);
  parseTimeStr(val.substring(c1 + 1, c2), d.onHour, d.onMin);
  parseTimeStr(val.substring(c2 + 1), d.offHour, d.offMin);
}

void uploadPhoto(uint32_t jobId) {
  uint8_t* bandBuf = (uint8_t*)malloc(BAND_BYTES);
  if (!bandBuf) return;

  for (int b = 0; b < BAND_COUNT; b++) {
    if (!camCaptureBand(b, bandBuf, BAND_BYTES)) break;

    bool sent = false;
    for (int attempt = 0; attempt < 2 && !sent; attempt++) {
      WiFiClient client;
      HTTPClient http;
      String url = String("http://") + VPS_HOST + ":" + String(VPS_PORT) +
                   "/esp/photo/band?job=" + String(jobId) +
                   "&band=" + String(b) +
                   "&total=" + String(BAND_COUNT) +
                   "&w=" + String(IMG_W) +
                   "&h=" + String(IMG_H);
      if (http.begin(client, url)) {
        http.setTimeout(5000);
        http.setReuse(false);
        http.addHeader("X-Device-Token", DEVICE_TOKEN);
        http.addHeader("Content-Type", "application/octet-stream");
        int code = http.POST(bandBuf, BAND_BYTES);
        http.end();
        if (code == 200) sent = true;
        else delay(200);
      }
    }

    if (!sent) break;
    if (otaStarted) ArduinoOTA.handle();
    otaServer.handleClient();
    yield();
  }

  free(bandBuf);
}

void pollVps() {
  if (WiFi.status() != WL_CONNECTED) return;

  bool synced = isTimeSynced();
  char timeStr[16] = "--:--:--";
  int wday = 0;
  if (synced) {
    time_t now;
    struct tm t;
    time(&now);
    localtime_r(&now, &t);
    snprintf(timeStr, sizeof(timeStr), "%02d:%02d:%02d", t.tm_hour, t.tm_min, t.tm_sec);
    wday = (t.tm_wday + 6) % 7;
  }

  String body;
  body.reserve(160);
  body += "relay=";   body += relayState ? "1\n" : "0\n";
  body += "mode=";    body += String(cfg.mode) + "\n";
  body += "synced=";  body += synced ? "1\n" : "0\n";
  body += "time=";    body += String(timeStr) + "\n";
  body += "wday=";    body += String(wday) + "\n";
  body += "rssi=";    body += String(WiFi.RSSI()) + "\n";
  body += "heap=";    body += String(ESP.getFreeHeap()) + "\n";
  body += "cfg_ver="; body += String(cfg.cfgVer) + "\n";

  WiFiClient client;
  HTTPClient http;
  String url = String("http://") + VPS_HOST + ":" + String(VPS_PORT) + "/esp/poll";
  if (!http.begin(client, url)) return;

  http.setTimeout(4000);
  http.setReuse(false);
  http.addHeader("X-Device-Token", DEVICE_TOKEN);
  http.addHeader("Content-Type", "text/plain");

  int code = http.POST(body);
  lastHttpCode = code;
  if (code != 200) {
    http.end();
    return;
  }

  String resp = http.getString();
  http.end();

  uint32_t newVer = cfg.cfgVer;
  uint32_t photoJob = 0;
  bool cfgChanged = false;
  bool tzChanged = false;

  int pos = 0;
  while (pos < (int)resp.length()) {
    int nl = resp.indexOf('\n', pos);
    if (nl < 0) nl = resp.length();
    String line = resp.substring(pos, nl);
    line.trim();
    pos = nl + 1;

    int eq = line.indexOf('=');
    if (eq < 0) continue;
    String k = line.substring(0, eq);
    String v = line.substring(eq + 1);

    if (k == "cfg_ver") {
      newVer = (uint32_t)v.toInt();
    } else if (k == "photo_job") {
      photoJob = (uint32_t)v.toInt();
    } else if (k == "utc") {
      int u = v.toInt();
      if (u >= -12 && u <= 14) {
        if (cfg.utcOffset != u) tzChanged = true;
        cfg.utcOffset = (int8_t)u;
        cfgChanged = true;
      }
    } else if (k == "mode") {
      int m = v.toInt();
      if (m >= 0 && m <= 2) { cfg.mode = (uint8_t)m; cfgChanged = true; }
    } else if (k == "per_day") {
      cfg.perDayMode = (v.toInt() != 0);
      cfgChanged = true;
    } else if (k == "daily") {
      parseDayLine(v, cfg.daily);
      cfgChanged = true;
    } else if (k.length() == 2 && k[0] == 'd' && k[1] >= '0' && k[1] <= '6') {
      parseDayLine(v, cfg.days[k[1] - '0']);
      cfgChanged = true;
    }
  }

  if (cfgChanged && newVer != cfg.cfgVer) {
    cfg.cfgVer = newVer;
    saveConfig();
    if (tzChanged) startNtpSync();
    updateLightLogic();
  }

  if (photoJob > 0) {
    uploadPhoto(photoJob);
  }
}

void setupLocalOtaWeb() {
  otaServer.on("/", HTTP_GET, []() {
    String html = "<!doctype html><meta charset='utf-8'><body style='font-family:sans-serif;background:#111;color:#eee;padding:20px'>"
                  "<h3>Флорариум ESP32 (VPS-клиент)</h3>"
                  "<p>Свет: " + String(relayState ? "ВКЛ" : "ВЫКЛ") +
                  " | Последний HTTP от VPS: " + String(lastHttpCode) +
                  " | Free RAM: " + String(ESP.getFreeHeap() / 1024) + " КБ</p>"
                  "<form method='POST' action='/update' enctype='multipart/form-data'>"
                  "<input type='file' name='firmware' accept='.bin' required> "
                  "<button type='submit'>Прошить .bin по Wi-Fi</button></form></body>";
    otaServer.send(200, "text/html; charset=utf-8", html);
  });

  otaServer.on("/update", HTTP_POST,
    []() {
      bool ok = !Update.hasError();
      otaServer.send(ok ? 200 : 500, "text/plain; charset=utf-8", ok ? "OK, rebooting..." : "Update failed");
      if (ok) { delay(500); ESP.restart(); }
    },
    []() {
      HTTPUpload& up = otaServer.upload();
      if (up.status == UPLOAD_FILE_START)      Update.begin(UPDATE_SIZE_UNKNOWN);
      else if (up.status == UPLOAD_FILE_WRITE) Update.write(up.buf, up.currentSize);
      else if (up.status == UPLOAD_FILE_END)   Update.end(true);
    }
  );
  otaServer.begin();
}

void setup() {
  setRelay(false);
  Serial.begin(115200);
  delay(200);

  loadConfig();
  camInit();

  WiFi.mode(WIFI_STA);
  WiFi.setHostname(OTA_HOSTNAME);
  WiFi.setAutoReconnect(true);
  WiFi.persistent(false);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  setupLocalOtaWeb();
  startNtpSync();
}

void loop() {
  unsigned long nowMs = millis();

  if (WiFi.status() == WL_CONNECTED) {
    if (!otaStarted) {
      ArduinoOTA.setHostname(OTA_HOSTNAME);
      ArduinoOTA.begin();
      MDNS.addService("http", "tcp", 80);
      otaStarted = true;
    }
    ArduinoOTA.handle();

    if (!isTimeSynced() && nowMs - lastNtpMs >= 15000) {
      lastNtpMs = nowMs;
      startNtpSync();
    }
    if (nowMs - lastPollMs >= POLL_INTERVAL_MS) {
      lastPollMs = nowMs;
      pollVps();
    }
  } else if (nowMs - lastWifiMs >= 30000) {
    lastWifiMs = nowMs;
    WiFi.reconnect();
  }

  otaServer.handleClient();

  if (nowMs - lastLogicMs >= 1000) {
    lastLogicMs = nowMs;
    updateLightLogic();
  }

  delay(5);
}
