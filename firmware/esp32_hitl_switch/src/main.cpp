#include <Arduino.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>

// ============================================================================
// SentinelGrid — ESP32 Human-in-the-Loop (HITL) Switch Node (Phase 1 & 2 Stub)
// Responsibilities:
//   1. Authenticate to ThunderID as dedicated `hitl-switch` hardware client
//   2. Poll Go Gateway `GET /hitl/pending` and blink Red alert LED when active
//   3. Capture physical APPROVE / DENY button presses and send `POST /hitl/decide`
// ============================================================================

namespace {

constexpr char WIFI_SSID[]          = "TODO_WIFI_SSID";
constexpr char WIFI_PASSWORD[]      = "TODO_WIFI_PASSWORD";
constexpr char GATEWAY_BASE_URL[]   = "http://192.168.1.10:8080";
constexpr char THUNDERID_TOKEN_EP[] = "http://192.168.1.10:8090/oauth2/token";
constexpr char HITL_CLIENT_ID[]     = "hitl-switch";

constexpr int PIN_BTN_APPROVE = 18;  // Active-LOW momentary pushbutton
constexpr int PIN_BTN_DENY    = 19;  // Active-LOW momentary pushbutton
constexpr int PIN_LED_ALERT   = 23;  // Blinking Red LED when approval is pending

constexpr uint32_t POLL_MS     = 3000;
constexpr uint32_t BLINK_MS    = 350;
constexpr uint32_t DEBOUNCE_MS = 250;

String   g_activeRequestID = "";
bool     g_ledState        = false;
uint32_t g_lastPollAt      = 0;
uint32_t g_lastBlinkAt     = 0;
uint32_t g_lastButtonAt    = 0;

String fetchHitlAccessToken() {
    // TODO(Phase 2): Exchange `hitl-switch` client credentials + mbedTLS ES256 DPoP proof
    // against THUNDERID_TOKEN_EP for a DPoP-bound token carrying `rack:hitl:decide`.
    return "TODO_THUNDERID_HITL_DPOP_ACCESS_TOKEN";
}

void pollPendingApprovals() {
    if (WiFi.status() != WL_CONNECTED) {
        return;
    }

    HTTPClient http;
    String url = String(GATEWAY_BASE_URL) + "/hitl/pending";
    http.begin(url);
    http.addHeader("X-Simulated-Client", HITL_CLIENT_ID);
    // TODO(Phase 2): Attach Authorization: DPoP <token> + fresh ES256 DPoP proof header.

    int code = http.GET();
    if (code == 200) {
        JsonDocument doc;
        if (deserializeJson(doc, http.getString()) == DeserializationError::Ok) {
            JsonArray pending = doc["pending"].as<JsonArray>();
            if (pending.size() > 0) {
                g_activeRequestID = pending[0]["request_id"] | "";
                Serial.printf("[hitl] Pending approval active: %s\n", g_activeRequestID.c_str());
            } else {
                g_activeRequestID = "";
            }
        }
    }
    http.end();
}

void submitOperatorDecision(const char* decision) {
    if (g_activeRequestID.length() == 0) {
        return;
    }

    Serial.printf("[hitl] Operator pressed %s for request_id=%s\n", decision, g_activeRequestID.c_str());
    if (WiFi.status() != WL_CONNECTED) {
        Serial.println("[hitl] WiFi offline; cannot dispatch decision.");
        return;
    }

    JsonDocument body;
    body["request_id"] = g_activeRequestID;
    body["decision"]   = decision;
    String payload;
    serializeJson(body, payload);

    HTTPClient http;
    String url = String(GATEWAY_BASE_URL) + "/hitl/decide";
    http.begin(url);
    http.addHeader("Content-Type", "application/json");
    http.addHeader("X-Simulated-Client", HITL_CLIENT_ID);
    // TODO(Phase 2): Use fetchHitlAccessToken() + mbedTLS ES256 DPoP header.
    (void)fetchHitlAccessToken;

    int code = http.POST(payload);
    Serial.printf("[hitl] POST /hitl/decide HTTP %d\n", code);
    http.end();

    if (code >= 200 && code < 300) {
        g_activeRequestID = "";
        digitalWrite(PIN_LED_ALERT, LOW);
    }
}

}  // namespace

void setup() {
    Serial.begin(115200);
    delay(500);
    Serial.println("\n=== SentinelGrid ESP32 HITL Hardware Switch Booting ===");

    pinMode(PIN_BTN_APPROVE, INPUT_PULLUP);
    pinMode(PIN_BTN_DENY, INPUT_PULLUP);
    pinMode(PIN_LED_ALERT, OUTPUT);
    digitalWrite(PIN_LED_ALERT, LOW);

    WiFi.mode(WIFI_STA);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    Serial.printf("[wifi] Connecting to %s (Phase 1 stub)...\n", WIFI_SSID);
}

void loop() {
    uint32_t now = millis();

    if (now - g_lastPollAt >= POLL_MS) {
        g_lastPollAt = now;
        pollPendingApprovals();
    }

    // Blink Red alert LED whenever a high-risk action awaits physical confirmation.
    if (g_activeRequestID.length() > 0) {
        if (now - g_lastBlinkAt >= BLINK_MS) {
            g_lastBlinkAt = now;
            g_ledState = !g_ledState;
            digitalWrite(PIN_LED_ALERT, g_ledState ? HIGH : LOW);
        }

        if (now - g_lastButtonAt >= DEBOUNCE_MS) {
            if (digitalRead(PIN_BTN_APPROVE) == LOW) {
                g_lastButtonAt = now;
                submitOperatorDecision("APPROVED");
            } else if (digitalRead(PIN_BTN_DENY) == LOW) {
                g_lastButtonAt = now;
                submitOperatorDecision("DENIED");
            }
        }
    } else {
        digitalWrite(PIN_LED_ALERT, LOW);
    }
}
