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

#include "crypto.hpp"
#include "../exceptions.hpp"

#include <openssl/bn.h>
#include <openssl/evp.h>

#include <sodium/crypto_auth_hmacsha256.h>
#include <sodium/crypto_hash_sha256.h>
#include <sodium/crypto_hash_sha512.h>
#include <sodium/crypto_scalarmult.h>
#include <sodium/randombytes.h>
#include <sodium/utils.h>

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>

namespace hw { namespace trezor { namespace thp {
namespace {

  void append(Bytes &out, const void *data, size_t size)
  {
    if (!size)
      return;
    const auto *p = static_cast<const uint8_t *>(data);
    out.insert(out.end(), p, p + size);
  }

  void append_length_prefixed(Bytes &out, const void *data, size_t size)
  {
    if (size > 0x7f)
      throw std::invalid_argument("CPace field is too long");
    out.push_back(static_cast<uint8_t>(size));
    append(out, data, size);
  }

  struct CipherContext {
    EVP_CIPHER_CTX *value = EVP_CIPHER_CTX_new();
    CipherContext()
    {
      if (!value)
        throw std::bad_alloc();
    }
    ~CipherContext() { EVP_CIPHER_CTX_free(value); }
    CipherContext(const CipherContext &) = delete;
    CipherContext &operator=(const CipherContext &) = delete;
  };

  struct BigNumContext {
    BN_CTX *value = BN_CTX_new();
    BigNumContext()
    {
      if (!value)
        throw std::bad_alloc();
    }
    ~BigNumContext() { BN_CTX_free(value); }
    BigNumContext(const BigNumContext &) = delete;
    BigNumContext &operator=(const BigNumContext &) = delete;
  };

  struct BigNum {
    BIGNUM *value = BN_new();
    BigNum()
    {
      if (!value)
        throw std::bad_alloc();
      BN_set_flags(value, BN_FLG_CONSTTIME);
    }
    ~BigNum() { BN_clear_free(value); }
    BigNum(const BigNum &) = delete;
    BigNum &operator=(const BigNum &) = delete;
  };

  void check_bn(int result)
  {
    if (result != 1)
      throw exc::SecurityException("THP: big-number operation failed");
  }

  void set_p25519(BIGNUM *p)
  {
    check_bn(BN_set_bit(p, 255));
    check_bn(BN_sub_word(p, 19));
  }

  void bn_from_le(BIGNUM *out, const uint8_t *input, size_t size)
  {
    Bytes reversed(size);
    std::reverse_copy(input, input + size, reversed.begin());
    if (!BN_bin2bn(reversed.data(), reversed.size(), out))
      throw std::bad_alloc();
    BN_set_flags(out, BN_FLG_CONSTTIME);
  }

  void bn_to_le(uint8_t *out, size_t out_size, const BIGNUM *input)
  {
    Bytes be(out_size, 0);
    if (BN_bn2binpad(input, be.data(), be.size()) < 0)
      throw exc::SecurityException("THP: big-number encoding failed");
    std::reverse_copy(be.begin(), be.end(), out);
  }

  void mod_mul(BIGNUM *out, const BIGNUM *a, const BIGNUM *b, const BIGNUM *p, BN_CTX *ctx)
  {
    check_bn(BN_mod_mul(out, a, b, p, ctx));
  }

  void mod_sqr(BIGNUM *out, const BIGNUM *a, const BIGNUM *p, BN_CTX *ctx)
  {
    mod_mul(out, a, a, p, ctx);
  }

} // namespace

  void wipe(void *data, size_t size) noexcept
  {
    if (data && size)
      sodium_memzero(data, size);
  }

  void wipe(Bytes &data) noexcept
  {
    wipe(data.data(), data.size());
  }

  void wipe(Key32 &data) noexcept
  {
    wipe(data.data(), data.size());
  }

  void random_bytes(void *data, size_t size)
  {
    randombytes_buf(data, size);
  }

  Key32 random_key()
  {
    Key32 result{};
    random_bytes(result.data(), result.size());
    return result;
  }

  Key32 sha256(const void *data, size_t size)
  {
    Key32 result{};
    if (crypto_hash_sha256(result.data(), static_cast<const uint8_t *>(data), size) != 0)
      throw exc::SecurityException("THP: SHA-256 failed");
    return result;
  }

  Key32 sha256(const Bytes &data)
  {
    return sha256(data.data(), data.size());
  }

  Key32 sha512_first32(const void *data, size_t size)
  {
    std::array<uint8_t, 64> full{};
    if (crypto_hash_sha512(full.data(), static_cast<const uint8_t *>(data), size) != 0)
      throw exc::SecurityException("THP: SHA-512 failed");
    Key32 result{};
    std::copy_n(full.begin(), result.size(), result.begin());
    wipe(full.data(), full.size());
    return result;
  }

  Key32 hmac_sha256(const void *key, size_t key_size, const void *data, size_t data_size)
  {
    crypto_auth_hmacsha256_state state;
    Key32 result{};
    if (crypto_auth_hmacsha256_init(&state, static_cast<const uint8_t *>(key), key_size) != 0 ||
        crypto_auth_hmacsha256_update(&state, static_cast<const uint8_t *>(data), data_size) != 0 ||
        crypto_auth_hmacsha256_final(&state, result.data()) != 0)
      throw exc::SecurityException("THP: HMAC-SHA-256 failed");
    wipe(&state, sizeof(state));
    return result;
  }

  void hkdf(const void *ck, size_t ck_size, const void *input, size_t input_size,
            Key32 &output1, Key32 &output2)
  {
    Key32 temporary = hmac_sha256(ck, ck_size, input, input_size);
    const uint8_t one = 1;
    output1 = hmac_sha256(temporary.data(), temporary.size(), &one, 1);

    Bytes second_input;
    second_input.reserve(output1.size() + 1);
    append(second_input, output1.data(), output1.size());
    second_input.push_back(2);
    output2 = hmac_sha256(temporary.data(), temporary.size(), second_input.data(), second_input.size());

    wipe(temporary);
    wipe(second_input);
  }

  Key32 x25519(const Key32 &private_key, const Key32 &public_key)
  {
    Key32 result{};
    if (crypto_scalarmult(result.data(), private_key.data(), public_key.data()) != 0)
      throw exc::SecurityException("THP: X25519 produced an all-zero shared secret");
    return result;
  }

  Key32 x25519_base(const Key32 &private_key)
  {
    Key32 result{};
    if (crypto_scalarmult_base(result.data(), private_key.data()) != 0)
      throw exc::SecurityException("THP: X25519 base-point multiplication failed");
    return result;
  }

  void x25519_keypair(Key32 &public_key, Key32 &private_key)
  {
    private_key = random_key();
    public_key = x25519_base(private_key);
  }

  Iv12 noise_iv(uint64_t nonce)
  {
    Iv12 iv{};
    for (size_t i = 0; i < 8; ++i)
      iv[4 + i] = static_cast<uint8_t>(nonce >> (56 - 8 * i));
    return iv;
  }

  bool aes256gcm_encrypt(const Key32 &key, const Iv12 &iv,
                         const void *aad, size_t aad_size,
                         const void *plaintext, size_t plaintext_size,
                         Bytes &ciphertext)
  {
    if (aad_size > INT32_MAX || plaintext_size > INT32_MAX)
      return false;

    CipherContext ctx;
    if (EVP_EncryptInit_ex(ctx.value, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.value, EVP_CTRL_GCM_SET_IVLEN, iv.size(), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.value, nullptr, nullptr, key.data(), iv.data()) != 1)
      return false;

    ciphertext.resize(plaintext_size + AES_GCM_TAG_SIZE);
    int length = 0;
    if (aad_size && EVP_EncryptUpdate(ctx.value, nullptr, &length,
                                      static_cast<const uint8_t *>(aad), aad_size) != 1)
      return false;

    int written = 0;
    if (plaintext_size && EVP_EncryptUpdate(ctx.value, ciphertext.data(), &written,
                                            static_cast<const uint8_t *>(plaintext), plaintext_size) != 1)
      return false;

    int final_size = 0;
    if (EVP_EncryptFinal_ex(ctx.value, ciphertext.data() + written, &final_size) != 1 ||
        static_cast<size_t>(written + final_size) != plaintext_size ||
        EVP_CIPHER_CTX_ctrl(ctx.value, EVP_CTRL_GCM_GET_TAG, AES_GCM_TAG_SIZE,
                            ciphertext.data() + plaintext_size) != 1)
      return false;
    return true;
  }

  bool aes256gcm_decrypt(const Key32 &key, const Iv12 &iv,
                         const void *aad, size_t aad_size,
                         const void *ciphertext, size_t ciphertext_size,
                         Bytes &plaintext)
  {
    if (ciphertext_size < AES_GCM_TAG_SIZE || aad_size > INT32_MAX || ciphertext_size > INT32_MAX)
      return false;
    const size_t plaintext_size = ciphertext_size - AES_GCM_TAG_SIZE;

    CipherContext ctx;
    if (EVP_DecryptInit_ex(ctx.value, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.value, EVP_CTRL_GCM_SET_IVLEN, iv.size(), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.value, nullptr, nullptr, key.data(), iv.data()) != 1)
      return false;

    plaintext.resize(plaintext_size);
    int length = 0;
    if (aad_size && EVP_DecryptUpdate(ctx.value, nullptr, &length,
                                      static_cast<const uint8_t *>(aad), aad_size) != 1)
      return false;

    int written = 0;
    if (plaintext_size && EVP_DecryptUpdate(ctx.value, plaintext.data(), &written,
                                            static_cast<const uint8_t *>(ciphertext), plaintext_size) != 1)
      return false;

    auto *tag = const_cast<uint8_t *>(static_cast<const uint8_t *>(ciphertext) + plaintext_size);
    if (EVP_CIPHER_CTX_ctrl(ctx.value, EVP_CTRL_GCM_SET_TAG, AES_GCM_TAG_SIZE, tag) != 1)
      return false;

    int final_size = 0;
    const bool valid = EVP_DecryptFinal_ex(ctx.value, plaintext.data() + written, &final_size) == 1 &&
                       static_cast<size_t>(written + final_size) == plaintext_size;
    if (!valid)
    {
      wipe(plaintext);
      plaintext.clear();
    }
    return valid;
  }

  bool equal_constant_time(const void *lhs, const void *rhs, size_t size)
  {
    return sodium_memcmp(lhs, rhs, size) == 0;
  }

  Key32 elligator2(const Key32 &input)
  {
    // map_to_curve_elligator2_curve25519 from RFC 9380, section G.2.1.
    BigNumContext ctx;
    BigNum p, j, u, tv1, tv2, tv3, xd, x1n, x2n, xn, gxd, gx1, y11, y12, y1, x, exponent, c3;
    set_p25519(p.value);
    check_bn(BN_set_word(j.value, 486662));

    Bytes masked(input.begin(), input.end());
    masked[31] &= 0x7f;
    bn_from_le(u.value, masked.data(), masked.size());
    check_bn(BN_mod(u.value, u.value, p.value, ctx.value));

    mod_sqr(tv1.value, u.value, p.value, ctx.value);
    check_bn(BN_mod_lshift1(tv1.value, tv1.value, p.value, ctx.value));
    check_bn(BN_mod_add(xd.value, tv1.value, BN_value_one(), p.value, ctx.value));
    BN_zero(x1n.value);
    check_bn(BN_mod_sub(x1n.value, x1n.value, j.value, p.value, ctx.value));

    mod_sqr(tv2.value, xd.value, p.value, ctx.value);
    mod_mul(gxd.value, tv2.value, xd.value, p.value, ctx.value);

    mod_mul(gx1.value, j.value, tv1.value, p.value, ctx.value);
    mod_mul(gx1.value, gx1.value, x1n.value, p.value, ctx.value);
    check_bn(BN_mod_add(gx1.value, gx1.value, tv2.value, p.value, ctx.value));
    mod_mul(gx1.value, gx1.value, x1n.value, p.value, ctx.value);

    mod_sqr(tv3.value, gxd.value, p.value, ctx.value);
    mod_sqr(tv2.value, tv3.value, p.value, ctx.value);
    mod_mul(tv3.value, tv3.value, gxd.value, p.value, ctx.value);
    mod_mul(tv3.value, tv3.value, gx1.value, p.value, ctx.value);
    mod_mul(tv2.value, tv2.value, tv3.value, p.value, ctx.value);

    // exponent = (p - 5) / 8
    if (!BN_copy(exponent.value, p.value)) throw std::bad_alloc();
    check_bn(BN_sub_word(exponent.value, 5));
    check_bn(BN_rshift(exponent.value, exponent.value, 3));
    check_bn(BN_mod_exp(y11.value, tv2.value, exponent.value, p.value, ctx.value));
    mod_mul(y11.value, y11.value, tv3.value, p.value, ctx.value);

    // sqrt(-1), from RFC 9380.
    if (BN_dec2bn(&c3.value,
      "19681161376707505956807079304988542015446066515923890162744021073123829784752") <= 0)
      throw exc::SecurityException("THP: invalid Elligator constant");
    mod_mul(y12.value, y11.value, c3.value, p.value, ctx.value);
    mod_sqr(tv2.value, y11.value, p.value, ctx.value);
    mod_mul(tv2.value, tv2.value, gxd.value, p.value, ctx.value);
    const bool e1 = BN_cmp(tv2.value, gx1.value) == 0;
    if (!BN_copy(y1.value, e1 ? y11.value : y12.value)) throw std::bad_alloc();

    mod_mul(x2n.value, x1n.value, tv1.value, p.value, ctx.value);
    mod_sqr(tv2.value, y1.value, p.value, ctx.value);
    mod_mul(tv2.value, tv2.value, gxd.value, p.value, ctx.value);
    const bool e3 = BN_cmp(tv2.value, gx1.value) == 0;
    if (!BN_copy(xn.value, e3 ? x1n.value : x2n.value)) throw std::bad_alloc();

    if (!BN_copy(exponent.value, p.value)) throw std::bad_alloc();
    check_bn(BN_sub_word(exponent.value, 2));
    check_bn(BN_mod_exp(x.value, xd.value, exponent.value, p.value, ctx.value));
    mod_mul(x.value, xn.value, x.value, p.value, ctx.value);

    Key32 result{};
    bn_to_le(result.data(), result.size(), x.value);
    return result;
  }

  Key32 cpace_generator(const std::string &prs, const Bytes &ci, const Bytes &sid)
  {
    static const std::string dsi = "CPace255";
    Bytes generator_string;
    append_length_prefixed(generator_string, dsi.data(), dsi.size());
    append_length_prefixed(generator_string, prs.data(), prs.size());

    const size_t zpad_size = generator_string.size() + 1 < 128
      ? 128 - (generator_string.size() + 1) : 0;
    const Bytes zpad(zpad_size, 0);
    append_length_prefixed(generator_string, zpad.data(), zpad.size());
    append_length_prefixed(generator_string, ci.data(), ci.size());
    append_length_prefixed(generator_string, sid.data(), sid.size());

    const Key32 pregenerator = sha512_first32(generator_string.data(), generator_string.size());
    wipe(generator_string);
    return elligator2(pregenerator);
  }

  std::string derive_pairing_code(const Key32 &handshake_hash,
                                  const void *secret, size_t secret_size,
                                  const void *challenge, size_t challenge_size)
  {
    Bytes input;
    input.reserve(1 + handshake_hash.size() + secret_size + challenge_size);
    input.push_back(2); // ThpPairingMethod.CodeEntry
    append(input, handshake_hash.data(), handshake_hash.size());
    append(input, secret, secret_size);
    append(input, challenge, challenge_size);
    const Key32 hash = sha256(input);
    wipe(input);

    BigNum value, million, remainder;
    if (!BN_bin2bn(hash.data(), hash.size(), value.value) ||
        !BN_set_word(million.value, 1000000))
      throw std::bad_alloc();
    BigNumContext ctx;
    check_bn(BN_mod(remainder.value, value.value, million.value, ctx.value));
    const unsigned long code = BN_get_word(remainder.value);

    std::ostringstream out;
    out << std::setw(6) << std::setfill('0') << code;
    return out.str();
  }

  CpaceResult cpace_host(const std::string &code, const Key32 &handshake_hash,
                         const Key32 &trezor_public_key,
                         const Key32 *test_private_key)
  {
    if (code.size() != 6 || !std::all_of(code.begin(), code.end(), [](char c) { return c >= '0' && c <= '9'; }))
      throw std::invalid_argument("THP pairing code must contain exactly six digits");

    static const Key32 zero{};
    if (trezor_public_key == zero)
      throw exc::SecurityException("THP: degenerate CPace public key");

    const Key32 generator = cpace_generator(code, Bytes(handshake_hash.begin(), handshake_hash.end()));
    Key32 private_key = test_private_key ? *test_private_key : random_key();
    CpaceResult result;
    result.public_key = x25519(private_key, generator);
    result.shared_secret = x25519(private_key, trezor_public_key);
    if (result.public_key == zero || result.shared_secret == zero)
      throw exc::SecurityException("THP: degenerate CPace result");
    wipe(private_key);
    return result;
  }

}}}
