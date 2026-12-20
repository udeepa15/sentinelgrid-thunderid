#include <Arduino.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>

// ============================================================================
// SentinelGrid — ESP32 Observer Agent Node (Phase 1 & 2 Starter Skeleton)
// Responsibilities:
//   1. Generate on-chip ECDSA P-256 keypair in SRAM/NVS for RFC 9449 DPoP proofs
//   2. Sample rack temperature/current sensors
//   3. Execute a bounded ReAct loop (MAX_STEPS = 5) against Ollama + Go MCP Gateway
// ============================================================================

namespace {

constexpr char WIFI_SSID[]        = "TODO_WIFI_SSID";
constexpr char WIFI_PASSWORD[]    = "TODO_WIFI_PASSWORD";
constexpr char GATEWAY_MCP_URL[]  = "http://192.168.1.10:8080/mcp";
constexpr char THUNDERID_URL[]    = "http://192.168.1.10:8090/oauth2/token";
constexpr char OLLAMA_CHAT_URL[]  = "http://192.168.1.10:11434/api/chat";

constexpr uint8_t  MAX_STEPS              = 5;
constexpr float    TEMP_ALERT_THRESHOLD_C = 45.0f;
constexpr uint32_t POLL_INTERVAL_MS       = 10000;
constexpr int      PIN_TEMP_ADC           = 34;

mbedtls_ecdsa_context    g_dpopKey;
mbedtls_entropy_context  g_entropy;
mbedtls_ctr_drbg_context g_ctrDrbg;
bool                     g_keyReady = false;

bool initDPoPKeypair() {
    mbedtls_ecdsa_init(&g_dpopKey);
    mbedtls_entropy_init(&g_entropy);
    mbedtls_ctr_drbg_init(&g_ctrDrbg);

    const char* pers = "sentinelgrid-esp32-observer-dpop";
    int rc = mbedtls_ctr_drbg_seed(
        &g_ctrDrbg,
        mbedtls_entropy_func,
        &g_entropy,
        reinterpret_cast<const unsigned char*>(pers),
        strlen(pers)
    );
    if (rc != 0) {
        Serial.printf("[dpop] ctr_drbg_seed failed: -0x%04X\n", -rc);
        return false;
    }

    rc = mbedtls_ecdsa_genkey(&g_dpopKey, MBEDTLS_ECP_DP_SECP256R1, mbedtls_ctr_drbg_random, &g_ctrDrbg);
    if (rc != 0) {
        Serial.printf("[dpop] P-256 key generation failed: -0x%04X\n", -rc);
        return false;
    }

    Serial.println("[dpop] Ephemeral ECDSA P-256 DPoP keypair generated on-chip.");
    return true;
}

// Builds an ES256-signed RFC 9449 DPoP proof header using mbedTLS P-256 primitives.
String buildDPoPProofHeader(const char* httpMethod, const char* httpURI) {
    if (!g_keyReady) {
        return "";
    }

    uint8_t digest[32] = {0};
    String signingInputStub = String(httpMethod) + ":" + String(httpURI) + ":" + String(millis());
    const mbedtls_md_info_t* mdInfo = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md(
        mdInfo,
        reinterpret_cast<const unsigned char*>(signingInputStub.c_str()),
        signingInputStub.length(),
        digest
    );

    // TODO(Phase 2): Export g_dpopKey.Q (X, Y) into base64url JWK header, serialize
    // {"jti","htm","htu","iat","ath"} payload, sign SHA-256(header.payload) via
    // mbedtls_ecdsa_write_signature / (r||s) raw concatenation, and base64url-encode.
    return "TODO_BASE64URL_ES256_DPOP_JWT";
}

float readRackTemperatureC() {
    // TODO(Phase 2): Replace simulated ADC conversion with DS18B20 / BME280 sensor driver.
    int raw = analogRead(PIN_TEMP_ADC);
    return 38.0f + (static_cast<float>(raw % 150) / 10.0f);
}

String invokeMCPTool(const char* toolName, JsonVariantConst args) {
    if (WiFi.status() != WL_CONNECTED) {
        Serial.println("[mcp] WiFi offline; skipping HTTP call.");
        return "{}";
    }

    JsonDocument rpcDoc;
    rpcDoc["jsonrpc"] = "2.0";
    rpcDoc["id"]      = millis();
    rpcDoc["method"]  = "tools/call";
    JsonObject params = rpcDoc["params"].to<JsonObject>();
    params["name"]      = toolName;
    params["arguments"] = args;

    String requestBody;
    serializeJson(rpcDoc, requestBody);

    HTTPClient http;
    http.begin(GATEWAY_MCP_URL);
    http.addHeader("Content-Type", "application/json");
    http.addHeader("DPoP", buildDPoPProofHeader("POST", GATEWAY_MCP_URL));
    // TODO(Phase 2): Mint DPoP-bound access token from THUNDERID_URL and attach:
    // http.addHeader("Authorization", "DPoP " + accessToken);
    http.addHeader("X-Simulated-Client", "observer-agent");

    int code = http.POST(requestBody);
    String response = (code > 0) ? http.getString() : "{}";
    http.end();

    Serial.printf("[mcp] tool=%s status=%d resp=%s\n", toolName, code, response.c_str());
    return response;
}

void runCappedReActLoop(float measuredTempC) {
    Serial.printf("[react] Starting bounded ReAct incident loop (temp=%.1f C, max_steps=%u)\n",
                  measuredTempC, MAX_STEPS);

    String pendingRequestID = "";

    for (uint8_t step = 1; step <= MAX_STEPS; ++step) {
        Serial.printf("[react] Step %u/%u\n", step, MAX_STEPS);

        // TODO(Phase 2): Query OLLAMA_CHAT_URL with observation history to pick next tool dynamically.
        JsonDocument argsDoc;
        if (step == 1) {
            invokeMCPTool("get_rack_status", argsDoc.to<JsonObject>());
        } else if (step == 2) {
            invokeMCPTool("start_cooling", argsDoc.to<JsonObject>());
        } else if (step == 3 && measuredTempC > TEMP_ALERT_THRESHOLD_C + 5.0f) {
            JsonObject cutArgs = argsDoc.to<JsonObject>();
            cutArgs["reason"] = "ESP32 observer detected sustained thermal spike";
            String raw = invokeMCPTool("cut_power", cutArgs);

            JsonDocument respDoc;
            if (deserializeJson(respDoc, raw) == DeserializationError::Ok) {
                pendingRequestID = respDoc["result"]["request_id"] | "";
            }
        } else if (pendingRequestID.length() > 0) {
            JsonObject pollArgs = argsDoc.to<JsonObject>();
            pollArgs["request_id"] = pendingRequestID;
            String raw = invokeMCPTool("check_approval", pollArgs);

            JsonDocument respDoc;
            if (deserializeJson(respDoc, raw) == DeserializationError::Ok) {
                const char* status = respDoc["result"]["status"] | "PENDING_APPROVAL";
                if (strcmp(status, "APPROVED") == 0 || strcmp(status, "DENIED") == 0) {
                    Serial.printf("[react] Terminal HITL decision reached (%s); exiting loop.\n", status);
                    break;
                }
            }
        } else {
            Serial.println("[react] Cooling remediation dispatched; incident loop complete.");
            break;
        }
        delay(1000);
    }
}

}  // namespace

void setup() {
    Serial.begin(115200);
    delay(500);
    Serial.println("\n=== SentinelGrid ESP32 Observer Node Booting ===");

    pinMode(PIN_TEMP_ADC, INPUT);
    g_keyReady = initDPoPKeypair();

    // TODO(Phase 2): Enable blocking WiFi connect + NTP clock sync for DPoP `iat` claims.
    WiFi.mode(WIFI_STA);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    Serial.printf("[wifi] Connecting to %s (non-blocking Phase 1 stub)...\n", WIFI_SSID);
}

void loop() {
    float tempC = readRackTemperatureC();
    Serial.printf("[sensor] Rack temperature = %.2f C\n", tempC);

    if (tempC >= TEMP_ALERT_THRESHOLD_C) {
        runCappedReActLoop(tempC);
    }

    delay(POLL_INTERVAL_MS);
}
