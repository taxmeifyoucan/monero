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

#ifndef MONERO_TREZOR_THP_CRYPTO_H
#define MONERO_TREZOR_THP_CRYPTO_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace hw { namespace trezor { namespace thp {

  using Bytes = std::vector<uint8_t>;
  using Key32 = std::array<uint8_t, 32>;
  using Iv12 = std::array<uint8_t, 12>;

  constexpr size_t AES_GCM_TAG_SIZE = 16;

  void wipe(void *data, size_t size) noexcept;
  void wipe(Bytes &data) noexcept;
  void wipe(Key32 &data) noexcept;

  void random_bytes(void *data, size_t size);
  Key32 random_key();

  Key32 sha256(const void *data, size_t size);
  Key32 sha256(const Bytes &data);
  Key32 sha512_first32(const void *data, size_t size);
  Key32 hmac_sha256(const void *key, size_t key_size, const void *data, size_t data_size);

  // THP's two-output HKDF: temp = HMAC(ck, input), then outputs 1 and 2.
  void hkdf(const void *ck, size_t ck_size, const void *input, size_t input_size,
            Key32 &output1, Key32 &output2);

  Key32 x25519(const Key32 &private_key, const Key32 &public_key);
  Key32 x25519_base(const Key32 &private_key);
  void x25519_keypair(Key32 &public_key, Key32 &private_key);

  Iv12 noise_iv(uint64_t nonce);
  bool aes256gcm_encrypt(const Key32 &key, const Iv12 &iv,
                         const void *aad, size_t aad_size,
                         const void *plaintext, size_t plaintext_size,
                         Bytes &ciphertext);
  bool aes256gcm_decrypt(const Key32 &key, const Iv12 &iv,
                         const void *aad, size_t aad_size,
                         const void *ciphertext, size_t ciphertext_size,
                         Bytes &plaintext);

  bool equal_constant_time(const void *lhs, const void *rhs, size_t size);

  // CPace255 generator derivation and Elligator2 map from RFC 9380. The sid
  // parameter is empty for THP pairing, but is exposed for RFC test vectors.
  Key32 elligator2(const Key32 &input);
  Key32 cpace_generator(const std::string &prs, const Bytes &ci,
                        const Bytes &sid = Bytes());
  std::string derive_pairing_code(const Key32 &handshake_hash,
                                  const void *secret, size_t secret_size,
                                  const void *challenge, size_t challenge_size);

  struct CpaceResult {
    Key32 public_key{};
    Key32 shared_secret{};
  };

  // Perform the host side of CPace. An optional private key exists solely for
  // deterministic tests; production callers leave it null to use fresh random.
  CpaceResult cpace_host(const std::string &code, const Key32 &handshake_hash,
                         const Key32 &trezor_public_key,
                         const Key32 *test_private_key = nullptr);

}}}

#endif // MONERO_TREZOR_THP_CRYPTO_H
