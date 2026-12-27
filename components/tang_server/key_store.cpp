#include "key_store.h"

#include <cinttypes>
#include <cstring>

#include <esp_err.h>
#include <esp_log.h>
#include <esp_random.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <mbedtls/platform_util.h>
#include <psa/crypto.h>

#include "esphome/core/log.h"

#include "tang_crypto.h"

namespace esphome::tang_server {

static const char *const TAG = "tang_server.store";

static const char *const NVS_NAMESPACE = "tang_server";
static const char *const NVS_KEY = "keys";

// Every record: magic (4) | format version (1) | ...
static constexpr uint8_t MAGIC[4] = {'T', 'A', 'N', 'G'};
static constexpr size_t HEADER_SIZE = sizeof(MAGIC) + 1;
// ... | the {"keys": [...]} JSON
static constexpr uint8_t FORMAT_PLAINTEXT = 1;
// ... | PBKDF2 iterations (4, big-endian) | salt (16) | GCM nonce (12) |
//     ciphertext (n) | GCM tag (16). Bytes 0-36 are the additional data.
static constexpr uint8_t FORMAT_PASSWORD = 2;
static constexpr size_t SALT_SIZE = 16;
static constexpr size_t NONCE_SIZE = 12;
static constexpr size_t TAG_SIZE = 16;
static constexpr size_t KEY_SIZE = 32;
static constexpr size_t ENCRYPTED_HEADER_SIZE = HEADER_SIZE + 4 + SALT_SIZE + NONCE_SIZE;
// A record cannot make /activate run for hours.
static constexpr uint32_t MAX_ITERATIONS = 10000000;

psa_status_t pbkdf2_sha256(const std::string &password, const uint8_t *salt, size_t salt_len, uint32_t iterations,
                           uint8_t out[32]) {
  // One output block: T1 = U1 ^ U2 ^ ... ^ Uc, U1 = HMAC(P, S || INT(1)),
  // Ui = HMAC(P, Ui-1). Same result as PSA_ALG_PBKDF2_HMAC, which cannot
  // yield in between.
  static constexpr psa_algorithm_t ALG = PSA_ALG_HMAC(PSA_ALG_SHA_256);
  static constexpr uint8_t BLOCK_INDEX[4] = {0, 0, 0, 1};
  uint8_t u[32], next[32];
  size_t u_len = 0;

  PsaKey key;
  psa_status_t status = key.import(PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_SIGN_MESSAGE, ALG,
                                   reinterpret_cast<const uint8_t *>(password.data()), password.size());
  psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
  if (status == PSA_SUCCESS)
    status = psa_mac_sign_setup(&op, key.id, ALG);
  if (status == PSA_SUCCESS)
    status = psa_mac_update(&op, salt, salt_len);
  if (status == PSA_SUCCESS)
    status = psa_mac_update(&op, BLOCK_INDEX, sizeof(BLOCK_INDEX));
  if (status == PSA_SUCCESS)
    status = psa_mac_sign_finish(&op, next, sizeof(next), &u_len);
  // Wipes the HMAC pads after a failure; a no-op after a successful finish.
  psa_mac_abort(&op);
  if (status == PSA_SUCCESS)
    memcpy(out, next, sizeof(next));

  for (uint32_t i = 1; status == PSA_SUCCESS && i < iterations; i++) {
    memcpy(u, next, sizeof(next));
    status = psa_mac_compute(key.id, ALG, u, sizeof(next), next, sizeof(next), &u_len);
    for (size_t j = 0; j < sizeof(next); j++)
      out[j] ^= next[j];
    if (i % 1000 == 0)
      vTaskDelay(1);
  }

  mbedtls_platform_zeroize(u, sizeof(u));
  mbedtls_platform_zeroize(next, sizeof(next));
  if (status != PSA_SUCCESS)
    mbedtls_platform_zeroize(out, 32);
  return status;
}

namespace {

/// The AES key for a record. Logs how long it took, which is the cost of
/// every /activate with a password.
bool derive_key(const std::string &password, const uint8_t *salt, uint32_t iterations, uint8_t key[KEY_SIZE],
                std::string &error) {
  uint32_t start = esp_log_timestamp();
  psa_status_t status = pbkdf2_sha256(password, salt, SALT_SIZE, iterations, key);
  if (status != PSA_SUCCESS) {
    error = "Key derivation failed";
    ESP_LOGE(TAG, "PBKDF2 failed: %d", static_cast<int>(status));
    return false;
  }
  ESP_LOGI(TAG, "PBKDF2 with %" PRIu32 " iterations took %" PRIu32 " ms", iterations, esp_log_timestamp() - start);
  return true;
}

/// AES-256-GCM. Encryption writes the ciphertext and then the tag to
/// `output`, which has room for `len + TAG_SIZE` bytes; decryption reads them
/// the same way from `input` and writes `len` bytes of plaintext, or fails
/// with PSA_ERROR_INVALID_SIGNATURE if the tag does not match. The cipher
/// context lives on the stack for the call: this runs in the activation task
/// or the main loop, never on the httpd task's small stack.
psa_status_t gcm(bool encrypt, const uint8_t key_bytes[KEY_SIZE], const uint8_t *nonce, const uint8_t *aad,
                 size_t aad_len, const uint8_t *input, size_t len, uint8_t *output) {
  PsaKey key;
  psa_status_t status = key.import(PSA_KEY_TYPE_AES, encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT,
                                   PSA_ALG_GCM, key_bytes, KEY_SIZE);
  if (status != PSA_SUCCESS)
    return status;
  size_t out_len = 0;
  if (encrypt) {
    status = psa_aead_encrypt(key.id, PSA_ALG_GCM, nonce, NONCE_SIZE, aad, aad_len, input, len, output,
                              len + TAG_SIZE, &out_len);
  } else {
    status = psa_aead_decrypt(key.id, PSA_ALG_GCM, nonce, NONCE_SIZE, aad, aad_len, input, len + TAG_SIZE, output,
                              len, &out_len);
  }
  if (status == PSA_SUCCESS && out_len != (encrypt ? len + TAG_SIZE : len))
    status = PSA_ERROR_CORRUPTION_DETECTED;
  return status;
}

}  // namespace

bool KeyStore::open() {
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &this->handle_);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "nvs_open failed: %s", esp_err_to_name(err));
    return false;
  }
  this->open_ = true;
  return true;
}

bool KeyStore::exists() {
  size_t len = 0;
  return this->open_ && nvs_get_blob(this->handle_, NVS_KEY, nullptr, &len) == ESP_OK;
}

KeyStore::LoadResult KeyStore::load(std::vector<uint8_t> &payload, std::string &error, const std::string *password) {
  if (!this->open_) {
    error = "NVS is not available";
    return LoadResult::ERROR;
  }

  size_t len = 0;
  esp_err_t err = nvs_get_blob(this->handle_, NVS_KEY, nullptr, &len);
  if (err == ESP_ERR_NVS_NOT_FOUND)
    return LoadResult::ABSENT;
  if (err != ESP_OK) {
    error = std::string("Cannot read the stored keys: ") + esp_err_to_name(err);
    return LoadResult::ERROR;
  }

  std::vector<uint8_t> record(len);
  ScopedWipe<std::vector<uint8_t>> wipe_record{record};
  err = nvs_get_blob(this->handle_, NVS_KEY, record.data(), &len);
  if (err != ESP_OK) {
    error = std::string("Cannot read the stored keys: ") + esp_err_to_name(err);
    return LoadResult::ERROR;
  }
  if (len < HEADER_SIZE || memcmp(record.data(), MAGIC, sizeof(MAGIC)) != 0) {
    error = "The stored keys are not a tang_server record";
    return LoadResult::ERROR;
  }

  wipe(payload);
  switch (record[sizeof(MAGIC)]) {
    case FORMAT_PLAINTEXT:
      if (password != nullptr) {
        error = "The stored keys are not encrypted";
        return LoadResult::NOT_ENCRYPTED;
      }
      payload.reserve(len - HEADER_SIZE);
      payload.assign(record.begin() + HEADER_SIZE, record.end());
      return LoadResult::OK;
    case FORMAT_PASSWORD:
      break;
    default:
      error = "The stored keys have an unknown format version";
      return LoadResult::ERROR;
  }

  if (password == nullptr) {
    error = "The stored keys are encrypted";
    return LoadResult::NEEDS_PASSWORD;
  }
  if (len < ENCRYPTED_HEADER_SIZE + TAG_SIZE) {
    error = "The stored keys are truncated";
    return LoadResult::ERROR;
  }

  const uint8_t *p = record.data() + HEADER_SIZE;
  uint32_t iterations = (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
  const uint8_t *salt = p + 4;
  const uint8_t *nonce = salt + SALT_SIZE;
  const uint8_t *ciphertext = record.data() + ENCRYPTED_HEADER_SIZE;
  size_t ciphertext_len = len - ENCRYPTED_HEADER_SIZE - TAG_SIZE;
  if (iterations == 0 || iterations > MAX_ITERATIONS) {
    error = "The stored keys have an invalid PBKDF2 iteration count";
    return LoadResult::ERROR;
  }

  uint8_t key[KEY_SIZE];
  if (!derive_key(*password, salt, iterations, key, error))
    return LoadResult::ERROR;

  // Sized once, so it never reallocates and leaves an unwiped copy.
  payload.resize(ciphertext_len);
  psa_status_t status =
      gcm(false, key, nonce, record.data(), ENCRYPTED_HEADER_SIZE, ciphertext, ciphertext_len, payload.data());
  mbedtls_platform_zeroize(key, sizeof(key));
  if (status == PSA_ERROR_INVALID_SIGNATURE) {
    wipe(payload);
    error = "Wrong password";
    return LoadResult::WRONG_PASSWORD;
  }
  if (status != PSA_SUCCESS) {
    wipe(payload);
    error = "Decryption failed";
    ESP_LOGE(TAG, "AES-GCM decryption failed: %d", static_cast<int>(status));
    return LoadResult::ERROR;
  }
  return LoadResult::OK;
}

bool KeyStore::store(const std::string &payload, std::string &error, const std::string *password,
                     uint32_t iterations) {
  if (!this->open_) {
    error = "NVS is not available";
    return false;
  }

  std::vector<uint8_t> record;
  ScopedWipe<std::vector<uint8_t>> wipe_record{record};
  if (password == nullptr) {
    record.reserve(HEADER_SIZE + payload.size());
    record.insert(record.end(), MAGIC, MAGIC + sizeof(MAGIC));
    record.push_back(FORMAT_PLAINTEXT);
    record.insert(record.end(), payload.begin(), payload.end());
    return this->write_(record, error);
  }

  // Header, then room for the ciphertext and the tag.
  record.resize(ENCRYPTED_HEADER_SIZE + payload.size() + TAG_SIZE);
  uint8_t *p = record.data();
  memcpy(p, MAGIC, sizeof(MAGIC));
  p[sizeof(MAGIC)] = FORMAT_PASSWORD;
  p += HEADER_SIZE;
  p[0] = iterations >> 24;
  p[1] = iterations >> 16;
  p[2] = iterations >> 8;
  p[3] = iterations;
  uint8_t *salt = p + 4;
  uint8_t *nonce = salt + SALT_SIZE;
  // The hardware RNG; with Wi-Fi running, it is a true random source.
  esp_fill_random(salt, SALT_SIZE);
  esp_fill_random(nonce, NONCE_SIZE);
  uint8_t *ciphertext = record.data() + ENCRYPTED_HEADER_SIZE;

  uint8_t key[KEY_SIZE];
  if (!derive_key(*password, salt, iterations, key, error))
    return false;
  psa_status_t status = gcm(true, key, nonce, record.data(), ENCRYPTED_HEADER_SIZE,
                            reinterpret_cast<const uint8_t *>(payload.data()), payload.size(), ciphertext);
  mbedtls_platform_zeroize(key, sizeof(key));
  if (status != PSA_SUCCESS) {
    error = "Encryption failed";
    ESP_LOGE(TAG, "AES-GCM encryption failed: %d", static_cast<int>(status));
    return false;
  }
  return this->write_(record, error);
}

bool KeyStore::write_(const std::vector<uint8_t> &record, std::string &error) {
  esp_err_t err = nvs_set_blob(this->handle_, NVS_KEY, record.data(), record.size());
  if (err == ESP_OK)
    err = nvs_commit(this->handle_);
  if (err != ESP_OK) {
    error = std::string("Cannot store the keys: ") + esp_err_to_name(err);
    return false;
  }
  ESP_LOGI(TAG, "Keys stored (%zu bytes, %s)", record.size(),
           record[sizeof(MAGIC)] == FORMAT_PASSWORD ? "encrypted" : "plaintext");
  return true;
}

bool KeyStore::erase(std::string &error) {
  if (!this->open_) {
    error = "NVS is not available";
    return false;
  }

  size_t len = 0;
  esp_err_t err = nvs_get_blob(this->handle_, NVS_KEY, nullptr, &len);
  if (err == ESP_ERR_NVS_NOT_FOUND)
    return true;

  // NVS only marks old entries as erased, so this does not guarantee the
  // old copy is gone from flash, but it makes it more likely.
  if (err == ESP_OK && len > 0) {
    std::vector<uint8_t> zeros(len, 0);
    nvs_set_blob(this->handle_, NVS_KEY, zeros.data(), zeros.size());
  }
  err = nvs_erase_key(this->handle_, NVS_KEY);
  if (err == ESP_OK)
    err = nvs_commit(this->handle_);
  if (err != ESP_OK) {
    error = std::string("Cannot erase the stored keys: ") + esp_err_to_name(err);
    return false;
  }
  ESP_LOGI(TAG, "Stored keys erased");
  return true;
}

}  // namespace esphome::tang_server
