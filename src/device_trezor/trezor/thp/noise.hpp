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

#ifndef MONERO_TREZOR_THP_NOISE_H
#define MONERO_TREZOR_THP_NOISE_H

#include "credentials.hpp"

namespace hw { namespace trezor { namespace thp {

  class CipherState {
  public:
    CipherState() = default;
    ~CipherState();
    CipherState(const CipherState &) = delete;
    CipherState &operator=(const CipherState &) = delete;
    CipherState(CipherState &&) = default;
    CipherState &operator=(CipherState &&) = default;

    void initialize(const Key32 &key);
    Bytes seal(const void *plaintext, size_t plaintext_size);
    Bytes open(const void *ciphertext, size_t ciphertext_size);
    uint64_t nonce() const { return m_nonce; }

  private:
    Key32 m_key{};
    uint64_t m_nonce = 0;
    bool m_initialized = false;
  };

  enum class PairingState : uint8_t {
    UNPAIRED = 0,
    PAIRED = 1,
    PAIRED_AUTOCONNECT = 2,
  };

  class NoiseHandshake {
  public:
    explicit NoiseHandshake(const Bytes &device_properties);
    ~NoiseHandshake();
    NoiseHandshake(const NoiseHandshake &) = delete;
    NoiseHandshake &operator=(const NoiseHandshake &) = delete;

    Bytes write_initiation_request(const Key32 *test_ephemeral_private = nullptr);
    Bytes write_completion_request(const Bytes &initiation_response,
                                   const CredentialStore &credentials,
                                   const Key32 *test_host_private = nullptr);
    PairingState read_completion_response(const Bytes &completion_response);

    CipherState &request_cipher() { return m_request_cipher; }
    CipherState &response_cipher() { return m_response_cipher; }
    const Key32 &handshake_hash() const { return m_handshake_hash; }
    Credential &active_credential() { return m_active_credential; }
    const Credential &active_credential() const { return m_active_credential; }
    bool credential_offered() const { return m_credential_offered; }
    bool credential_rejected() const { return m_credential_rejected; }

  private:
    enum class State {
      INITIAL,
      INITIATION_SENT,
      COMPLETION_SENT,
      OPEN,
    };

    void mix_hash(const void *data, size_t size);

    State m_state = State::INITIAL;
    Bytes m_device_properties;
    Key32 m_host_ephemeral_private{};
    Key32 m_host_ephemeral_public{};
    Key32 m_trezor_ephemeral_public{};
    Key32 m_trezor_masked_static_public{};
    Key32 m_hash{};
    Key32 m_chaining_key{};
    Key32 m_key{};
    Key32 m_handshake_hash{};
    CipherState m_request_cipher;
    CipherState m_response_cipher;
    Credential m_active_credential;
    bool m_credential_offered = false;
    bool m_credential_rejected = false;
  };

}}}

#endif // MONERO_TREZOR_THP_NOISE_H
