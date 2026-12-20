#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include <ArduinoJson.h>

// ============================================================================
// SentinelGrid — ESP32 Actuator Node (Phase 1 & 2 Starter Skeleton)
// Responsibilities:
//   1. Expose local HTTP command endpoints exclusively to the Go MCP Gateway
//   2. Toggle auxiliary cooling fan MOSFET/PWM, main power relay, and status LEDs
// ============================================================================

namespace {

constexpr char WIFI_SSID[]     = "TODO_WIFI_SSID";
constexpr char WIFI_PASSWORD[] = "TODO_WIFI_PASSWORD";

constexpr int PIN_POWER_RELAY = 26;
constexpr int PIN_COOLING_FAN = 27;
constexpr int PIN_LED_GREEN   = 25;
constexpr int PIN_LED_RED     = 33;

WebServer g_server(80);
bool      g_coolingActive = false;
bool      g_powerEnabled  = true;

void syncHardwareOutputs() {
    digitalWrite(PIN_POWER_RELAY, g_powerEnabled ? HIGH : LOW);
    digitalWrite(PIN_COOLING_FAN, g_coolingActive ? HIGH : LOW);
    digitalWrite(PIN_LED_GREEN, g_powerEnabled ? HIGH : LOW);
    digitalWrite(PIN_LED_RED, g_powerEnabled ? LOW : HIGH);
}

void sendStateJSON(int statusCode, const char* message) {
    JsonDocument doc;
    doc["status"]         = "ok";
    doc["message"]        = message;
    doc["cooling_active"] = g_coolingActive;
    doc["power_enabled"]  = g_powerEnabled;

    String payload;
    serializeJson(doc, payload);
    g_server.send(statusCode, "application/json", payload);
}

void handleHealth() {
    sendStateJSON(200, "esp32-actuator healthy");
}

void handleCoolingCommand() {
    JsonDocument body;
    if (deserializeJson(body, g_server.arg("plain")) != DeserializationError::Ok) {
        g_server.send(400, "application/json", "{\"error\":\"invalid JSON\"}");
        return;
    }

    // TODO(Phase 2): Verify mutual secret / gateway mTLS or signed gateway assertion header.
    g_coolingActive = body["enable"] | true;
    syncHardwareOutputs();
    Serial.printf("[actuator] Cooling fan set to %s\n", g_coolingActive ? "ON" : "OFF");
    sendStateJSON(200, "cooling state updated");
}

void handlePowerCommand() {
    JsonDocument body;
    if (deserializeJson(body, g_server.arg("plain")) != DeserializationError::Ok) {
        g_server.send(400, "application/json", "{\"error\":\"invalid JSON\"}");
        return;
    }

    bool cutRequested = body["cut"] | false;
    g_powerEnabled = !cutRequested;
    syncHardwareOutputs();
    Serial.printf("[actuator] Power relay set to %s\n", g_powerEnabled ? "ENABLED" : "CUT");
    sendStateJSON(200, "power relay updated");
}

}  // namespace

void setup() {
    Serial.begin(115200);
    delay(500);
    Serial.println("\n=== SentinelGrid ESP32 Actuator Node Booting ===");

    pinMode(PIN_POWER_RELAY, OUTPUT);
    pinMode(PIN_COOLING_FAN, OUTPUT);
    pinMode(PIN_LED_GREEN, OUTPUT);
    pinMode(PIN_LED_RED, OUTPUT);
    syncHardwareOutputs();

    WiFi.mode(WIFI_STA);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    Serial.printf("[wifi] Connecting to %s (Phase 1 stub)...\n", WIFI_SSID);

    g_server.on("/healthz", HTTP_GET, handleHealth);
    g_server.on("/actuate/cooling", HTTP_POST, handleCoolingCommand);
    g_server.on("/actuate/power", HTTP_POST, handlePowerCommand);
    g_server.begin();
    Serial.println("[http] Actuator HTTP listener ready on port 80.");
}

void loop() {
    g_server.handleClient();
}
