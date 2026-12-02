// Copyright (c) 2026, The Monero Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#include "noise.hpp"
#include "../exceptions.hpp"
#include "scope_guard.h"
#include "../messages/messages-thp.pb.h"

#include <cstring>

namespace hw { namespace trezor { namespace thp {
namespace {

  constexpr uint8_t PROTOCOL_NAME[32] = {
    'N', 'o', 'i', 's', 'e', '_', 'X', 'X', '_', '2', '5', '5', '1', '9',
    '_', 'A', 'E', 'S', 'G', 'C', 'M', '_', 'S', 'H', 'A', '2', '5', '6',
    0, 0, 0, 0
  };

  void append(Bytes &out, const void *data, size_t size)
  {
    if (!size)
      return;
    const auto *p = static_cast<const uint8_t *>(data);
    out.insert(out.end(), p, p + size);
  }

  void require(bool condition, const char *message)
  {
    if (!condition)
      throw exc::SecurityException(message);
  }

} // namespace

  CipherState::~CipherState()
  {
    wipe(m_key);
  }

  void CipherState::initialize(const Key32 &key)
  {
    m_key = key;
    m_nonce = 0;
    m_initialized = true;
  }

  Bytes CipherState::seal(const void *plaintext, size_t plaintext_size)
  {
    if (!m_initialized || m_nonce == UINT64_MAX)
      throw exc::SecurityException("THP: invalid request cipher state");
    Bytes ciphertext;
    if (!aes256gcm_encrypt(m_key, noise_iv(m_nonce), nullptr, 0,
                           plaintext, plaintext_size, ciphertext))
      throw exc::SecurityException("THP: AES-GCM encryption failed");
    ++m_nonce;
    return ciphertext;
  }

  Bytes CipherState::open(const void *ciphertext, size_t ciphertext_size)
  {
    if (!m_initialized || m_nonce == UINT64_MAX)
      throw exc::SecurityException("THP: invalid response cipher state");
    Bytes plaintext;
    if (!aes256gcm_decrypt(m_key, noise_iv(m_nonce), nullptr, 0,
                           ciphertext, ciphertext_size, plaintext))
      throw exc::SecurityException("THP: AES-GCM authentication failed");
    ++m_nonce;
    return plaintext;
  }

  NoiseHandshake::NoiseHandshake(const Bytes &device_properties)
    : m_device_properties(device_properties)
  {
    if (device_properties.empty())
      throw std::invalid_argument("THP: empty device properties");
  }

  NoiseHandshake::~NoiseHandshake()
  {
    wipe(m_device_properties);
    wipe(m_host_ephemeral_private);
    wipe(m_host_ephemeral_public);
    wipe(m_trezor_ephemeral_public);
    wipe(m_trezor_masked_static_public);
    wipe(m_hash);
    wipe(m_chaining_key);
    wipe(m_key);
    wipe(m_handshake_hash);
    wipe(m_active_credential.trezor_public_key);
    wipe(m_active_credential.host_private_key);
    wipe(m_active_credential.host_public_key);
    wipe(m_active_credential.credential);
  }

  void NoiseHandshake::mix_hash(const void *data, size_t size)
  {
    Bytes input;
    input.reserve(m_hash.size() + size);
    append(input, m_hash.data(), m_hash.size());
    append(input, data, size);
    m_hash = sha256(input);
    wipe(input);
  }

  Bytes NoiseHandshake::write_initiation_request(const Key32 *test_ephemeral_private)
  {
    require(m_state == State::INITIAL, "THP: handshake initiation repeated");

    m_host_ephemeral_private = test_ephemeral_private ? *test_ephemeral_private : random_key();
    m_host_ephemeral_public = x25519_base(m_host_ephemeral_private);

    Bytes initial;
    initial.reserve(sizeof(PROTOCOL_NAME) + m_device_properties.size());
    append(initial, PROTOCOL_NAME, sizeof(PROTOCOL_NAME));
    append(initial, m_device_properties.data(), m_device_properties.size());
    m_hash = sha256(initial);
    wipe(initial);

    mix_hash(m_host_ephemeral_public.data(), m_host_ephemeral_public.size());
    const uint8_t try_to_unlock = 1;
    mix_hash(&try_to_unlock, 1);

    Bytes request;
    request.reserve(33);
    append(request, m_host_ephemeral_public.data(), m_host_ephemeral_public.size());
    request.push_back(try_to_unlock);
    m_state = State::INITIATION_SENT;
    return request;
  }

  Bytes NoiseHandshake::write_completion_request(const Bytes &initiation_response,
                                                  const CredentialStore &credentials,
                                                  const Key32 *test_host_private)
  {
    require(m_state == State::INITIATION_SENT, "THP: unexpected handshake initiation response");
    require(initiation_response.size() == 96, "THP: malformed handshake initiation response");

    const uint8_t *response = initiation_response.data();
    std::copy_n(response, 32, m_trezor_ephemeral_public.begin());
    const uint8_t *encrypted_trezor_static = response + 32;
    const uint8_t *response_tag = response + 80;

    mix_hash(m_trezor_ephemeral_public.data(), m_trezor_ephemeral_public.size());
    Key32 dh1 = x25519(m_host_ephemeral_private, m_trezor_ephemeral_public);
    hkdf(PROTOCOL_NAME, sizeof(PROTOCOL_NAME), dh1.data(), dh1.size(), m_chaining_key, m_key);
    wipe(dh1);

    Bytes trezor_static;
    require(aes256gcm_decrypt(m_key, noise_iv(0), m_hash.data(), m_hash.size(),
                              encrypted_trezor_static, 48, trezor_static) &&
            trezor_static.size() == 32,
            "THP: cannot authenticate Trezor static key");
    std::copy_n(trezor_static.begin(), 32, m_trezor_masked_static_public.begin());
    wipe(trezor_static);
    mix_hash(encrypted_trezor_static, 48);

    Key32 dh2 = x25519(m_host_ephemeral_private, m_trezor_masked_static_public);
    hkdf(m_chaining_key.data(), m_chaining_key.size(), dh2.data(), dh2.size(), m_chaining_key, m_key);
    wipe(dh2);

    Bytes empty;
    require(aes256gcm_decrypt(m_key, noise_iv(0), m_hash.data(), m_hash.size(),
                              response_tag, 16, empty) && empty.empty(),
            "THP: handshake initiation tag is invalid");
    mix_hash(response_tag, 16);

    if (const Credential *match = credentials.find_matching(
          m_trezor_ephemeral_public, m_trezor_masked_static_public))
    {
      m_active_credential = *match;
      m_credential_offered = true;
    }
    else
    {
      if (test_host_private)
      {
        m_active_credential.host_private_key = *test_host_private;
        m_active_credential.host_public_key = x25519_base(m_active_credential.host_private_key);
      }
      else
      {
        x25519_keypair(m_active_credential.host_public_key, m_active_credential.host_private_key);
      }
      m_active_credential.credential.clear();
      m_credential_offered = false;
    }

    Bytes encrypted_host_static;
    require(aes256gcm_encrypt(m_key, noise_iv(1), m_hash.data(), m_hash.size(),
                              m_active_credential.host_public_key.data(), 32,
                              encrypted_host_static),
            "THP: cannot encrypt host static key");
    mix_hash(encrypted_host_static.data(), encrypted_host_static.size());

    Key32 dh3 = x25519(m_active_credential.host_private_key, m_trezor_ephemeral_public);
    hkdf(m_chaining_key.data(), m_chaining_key.size(), dh3.data(), dh3.size(), m_chaining_key, m_key);
    wipe(dh3);

    messages::thp::ThpHandshakeCompletionReqNoisePayload payload;
    if (m_credential_offered)
      payload.set_host_pairing_credential(m_active_credential.credential.data(),
                                          m_active_credential.credential.size());
    std::string serialized;
    if (!payload.SerializeToString(&serialized))
      throw exc::EncodingException("THP: cannot encode handshake credential payload");
    const epee::scope_guard serialized_cleaner([&serialized]() {
      if (!serialized.empty())
        wipe(&serialized[0], serialized.size());
    });

    Bytes encrypted_payload;
    require(aes256gcm_encrypt(m_key, noise_iv(0), m_hash.data(), m_hash.size(),
                              serialized.data(), serialized.size(), encrypted_payload),
            "THP: cannot encrypt handshake credential payload");
    mix_hash(encrypted_payload.data(), encrypted_payload.size());
    m_handshake_hash = m_hash;

    Bytes request;
    request.reserve(encrypted_host_static.size() + encrypted_payload.size());
    append(request, encrypted_host_static.data(), encrypted_host_static.size());
    append(request, encrypted_payload.data(), encrypted_payload.size());
    wipe(encrypted_host_static);
    wipe(encrypted_payload);
    m_state = State::COMPLETION_SENT;
    return request;
  }

  PairingState NoiseHandshake::read_completion_response(const Bytes &completion_response)
  {
    require(m_state == State::COMPLETION_SENT, "THP: unexpected handshake completion response");
    require(completion_response.size() == 17, "THP: malformed handshake completion response");

    Key32 request_key{}, response_key{};
    const uint8_t empty = 0;
    hkdf(m_chaining_key.data(), m_chaining_key.size(), &empty, 0, request_key, response_key);
    m_request_cipher.initialize(request_key);
    m_response_cipher.initialize(response_key);
    wipe(request_key);
    wipe(response_key);

    const Bytes state = m_response_cipher.open(completion_response.data(), completion_response.size());
    require(state.size() == 1 && state[0] <= 2, "THP: invalid Trezor pairing state");
    const PairingState pairing_state = static_cast<PairingState>(state[0]);

    // HH3 is mandatory: an endpoint for which no credential matched cannot
    // claim to be paired. Without this assert a rogue device can skip pairing.
    if (!m_credential_offered)
      require(pairing_state == PairingState::UNPAIRED,
              "THP: unknown device claims to be paired without a credential");
    m_credential_rejected = m_credential_offered && pairing_state == PairingState::UNPAIRED;

    wipe(m_chaining_key);
    wipe(m_key);
    m_state = State::OPEN;
    return pairing_state;
  }

}}}
