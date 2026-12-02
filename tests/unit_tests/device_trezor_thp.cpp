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

#include "device_trezor/trezor/thp/framing.hpp"
#include "device_trezor/trezor/thp/noise.hpp"
#include "device_trezor/trezor/thp/protocol.hpp"
#include "device_trezor/trezor/exceptions.hpp"
#include "device_trezor/trezor/messages/messages-common.pb.h"

#include <boost/filesystem.hpp>
#include <gtest/gtest.h>

#include <fstream>
#include <iomanip>
#include <sstream>

// Noise vectors were generated independently with Trezor's official Python
// noiseprotocol 0.3.1 implementation. CPace vectors come from Trezor's
// python/tests/test_cpace.py. No same-code protocol simulator is used for
// these known-answer checks; the scripted transport tests below separately
// exercise ABP, pairing, session creation, and channel recovery.
namespace hw::trezor::thp {
namespace {

  Bytes from_hex(const char *hex)
  {
    Bytes result;
    while (*hex)
    {
      unsigned int value = 0;
      EXPECT_EQ(1, sscanf(hex, "%2x", &value));
      result.push_back(static_cast<uint8_t>(value));
      hex += 2;
    }
    return result;
  }

  Key32 key_from_hex(const char *hex)
  {
    const Bytes bytes = from_hex(hex);
    EXPECT_EQ(32u, bytes.size());
    Key32 result{};
    std::copy(bytes.begin(), bytes.end(), result.begin());
    return result;
  }

  std::string to_hex(const uint8_t *data, size_t size)
  {
    std::ostringstream out;
    for (size_t i = 0; i < size; ++i)
      out << std::hex << std::setw(2) << std::setfill('0') << unsigned(data[i]);
    return out.str();
  }

  std::string to_hex(const Bytes &data) { return to_hex(data.data(), data.size()); }
  std::string to_hex(const Key32 &data) { return to_hex(data.data(), data.size()); }

  const char *DEVICE_PROPERTIES = "6d6f6e65726f2d7468702d746573742d70726f70657274696573";
  const char *HOST_EPHEMERAL_PRIVATE = "1111111111111111111111111111111111111111111111111111111111111111";
  const char *DEVICE_STATIC_PUBLIC = "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20";
  const char *HOST_STATIC_PRIVATE = "4444444444444444444444444444444444444444444444444444444444444444";
  const char *INITIATION_RESPONSE = "7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14c1336f5a7812dde776035cc06f9e707e4a01cdaa68d4db0ab4c7ea18c184656d9d44c401d10069f0bced11bc5aba52bd246deea8a1a440ff7a734a69e39a9d88";

  Credential test_credential()
  {
    Credential credential;
    credential.trezor_public_key = key_from_hex(DEVICE_STATIC_PUBLIC);
    credential.host_private_key = key_from_hex(HOST_STATIC_PRIVATE);
    credential.host_public_key = x25519_base(credential.host_private_key);
    credential.credential = from_hex("deadbeef");
    return credential;
  }

  class ScriptedDeviceCrypto {
  public:
    ScriptedDeviceCrypto()
      : m_properties(from_hex(DEVICE_PROPERTIES))
    {
      m_device_static_private.fill(0x22);
      m_device_ephemeral_private.fill(0x33);
      m_device_static_public = x25519_base(m_device_static_private);
      m_device_ephemeral_public = x25519_base(m_device_ephemeral_private);
    }

    void set_device_properties(const Bytes &properties) { m_properties = properties; }

    Bytes initiation_response(const Bytes &request)
    {
      EXPECT_EQ(33u, request.size());
      Key32 host_ephemeral{};
      std::copy_n(request.begin(), 32, host_ephemeral.begin());
      const uint8_t protocol_name[32] = {
        'N','o','i','s','e','_','X','X','_','2','5','5','1','9','_',
        'A','E','S','G','C','M','_','S','H','A','2','5','6',0,0,0,0};
      Bytes initial(protocol_name, protocol_name + sizeof(protocol_name));
      initial.insert(initial.end(), m_properties.begin(), m_properties.end());
      m_hash = sha256(initial);
      mix_hash(host_ephemeral.data(), host_ephemeral.size());
      mix_hash(&request[32], 1);
      mix_hash(m_device_ephemeral_public.data(), m_device_ephemeral_public.size());

      const Key32 dh1 = x25519(m_device_ephemeral_private, host_ephemeral);
      hkdf(protocol_name, sizeof(protocol_name), dh1.data(), dh1.size(), m_chaining_key, m_key);
      Bytes mask_input;
      mask_input.insert(mask_input.end(), m_device_static_public.begin(), m_device_static_public.end());
      mask_input.insert(mask_input.end(), m_device_ephemeral_public.begin(), m_device_ephemeral_public.end());
      const Key32 mask = sha256(mask_input);
      const Key32 masked_static = x25519(mask, m_device_static_public);
      Bytes encrypted_static;
      EXPECT_TRUE(aes256gcm_encrypt(m_key, noise_iv(0), m_hash.data(), m_hash.size(),
                                    masked_static.data(), masked_static.size(), encrypted_static));
      mix_hash(encrypted_static.data(), encrypted_static.size());
      const Key32 inner = x25519(m_device_static_private, host_ephemeral);
      const Key32 dh2 = x25519(mask, inner);
      hkdf(m_chaining_key.data(), m_chaining_key.size(), dh2.data(), dh2.size(), m_chaining_key, m_key);
      Bytes tag;
      EXPECT_TRUE(aes256gcm_encrypt(m_key, noise_iv(0), m_hash.data(), m_hash.size(), nullptr, 0, tag));
      mix_hash(tag.data(), tag.size());

      Bytes response;
      response.insert(response.end(), m_device_ephemeral_public.begin(), m_device_ephemeral_public.end());
      response.insert(response.end(), encrypted_static.begin(), encrypted_static.end());
      response.insert(response.end(), tag.begin(), tag.end());
      return response;
    }

    Bytes completion_response(const Bytes &request, bool already_paired = true)
    {
      EXPECT_GE(request.size(), 64u);
      Bytes host_static;
      EXPECT_TRUE(aes256gcm_decrypt(m_key, noise_iv(1), m_hash.data(), m_hash.size(),
                                    request.data(), 48, host_static));
      EXPECT_EQ(32u, host_static.size());
      mix_hash(request.data(), 48);
      Key32 host_public{};
      std::copy_n(host_static.begin(), 32, host_public.begin());
      const Key32 dh3 = x25519(m_device_ephemeral_private, host_public);
      hkdf(m_chaining_key.data(), m_chaining_key.size(), dh3.data(), dh3.size(), m_chaining_key, m_key);
      Bytes payload;
      EXPECT_TRUE(aes256gcm_decrypt(m_key, noise_iv(0), m_hash.data(), m_hash.size(),
                                    request.data() + 48, request.size() - 48, payload));
      mix_hash(request.data() + 48, request.size() - 48);

      Key32 request_key{}, response_key{};
      const uint8_t empty = 0;
      hkdf(m_chaining_key.data(), m_chaining_key.size(), &empty, 0, request_key, response_key);
      m_request_cipher.initialize(request_key);
      m_response_cipher.initialize(response_key);
      m_handshake_hash = m_hash;
      const uint8_t pairing_state = already_paired ? 1 : 0;
      return m_response_cipher.seal(&pairing_state, 1);
    }

    CipherState &request_cipher() { return m_request_cipher; }
    CipherState &response_cipher() { return m_response_cipher; }
    const Key32 &handshake_hash() const { return m_handshake_hash; }
    const Key32 &device_static_public() const { return m_device_static_public; }

  private:
    void mix_hash(const void *data, size_t size)
    {
      Bytes input;
      input.insert(input.end(), m_hash.begin(), m_hash.end());
      const auto *bytes = static_cast<const uint8_t *>(data);
      input.insert(input.end(), bytes, bytes + size);
      m_hash = sha256(input);
    }

    Bytes m_properties;
    Key32 m_device_static_private{};
    Key32 m_device_ephemeral_private{};
    Key32 m_device_static_public{};
    Key32 m_device_ephemeral_public{};
    Key32 m_hash{};
    Key32 m_handshake_hash{};
    Key32 m_chaining_key{};
    Key32 m_key{};
    CipherState m_request_cipher;
    CipherState m_response_cipher;
  };

  class ScriptedTransport : public Transport {
  public:
    explicit ScriptedTransport(bool already_paired = true)
      : m_already_paired(already_paired)
    {
      m_cpace_private.fill(0x55);
      m_pairing_secret.fill(0xa5);
    }

    void write(const google::protobuf::Message &) override { throw std::logic_error("raw transport only"); }
    void read(std::shared_ptr<google::protobuf::Message> &, messages::MessageType *) override
    {
      throw std::logic_error("raw transport only");
    }

    void write_chunk(const void *data, size_t size) override
    {
      Frame frame;
      const auto result = m_host_assembler.feed(data, size, frame);
      if (result == FrameAssembler::Result::COMPLETE)
        handle_host_frame(frame);
    }

    size_t read_chunk(void *data, size_t size, unsigned int = 0) override
    {
      if (m_outbound.empty())
        throw exc::TimeoutException("scripted transport has no response");
      if (size != THP_PACKET_SIZE)
        throw std::invalid_argument("invalid packet size");
      std::memcpy(data, m_outbound.data(), THP_PACKET_SIZE);
      m_outbound.erase(m_outbound.begin(), m_outbound.begin() + THP_PACKET_SIZE);
      return THP_PACKET_SIZE;
    }

    Bytes last_application_message;
    std::string pairing_code;
    unsigned int drop_acks = 0;
    unsigned int drop_allocation_responses = 0;
    bool inject_channel_error = false;
    bool end_seen = false;

  private:
    void queue_frame(const Frame &frame)
    {
      const Bytes wire = encode_frame(frame);
      m_outbound.insert(m_outbound.end(), wire.begin(), wire.end());
    }

    void queue_device_data(uint8_t type, const Bytes &payload)
    {
      Frame response{static_cast<uint8_t>(type | (m_device_sequence ? CTRL_SEQUENCE_BIT : 0)), 0x1234, payload};
      m_device_sequence = !m_device_sequence;
      queue_frame(response);
    }

    void queue_protobuf(uint8_t session, uint16_t type, const google::protobuf::Message &message)
    {
      std::string serialized;
      EXPECT_TRUE(message.SerializeToString(&serialized));
      Bytes plaintext{session, static_cast<uint8_t>(type >> 8), static_cast<uint8_t>(type)};
      plaintext.insert(plaintext.end(), serialized.begin(), serialized.end());
      queue_device_data(CTRL_ENCRYPTED_TRANSPORT,
        m_device_crypto.response_cipher().seal(plaintext.data(), plaintext.size()));
    }

    void handle_host_frame(const Frame &frame)
    {
      if (frame.is_ack())
        return;
      if (frame.control == CTRL_ALLOC_REQUEST)
      {
        EXPECT_EQ(THP_BROADCAST_CHANNEL, frame.channel_id);
        EXPECT_EQ(8u, frame.payload.size());
        m_host_sequence = false;
        m_device_sequence = false;
        if (drop_allocation_responses)
        {
          --drop_allocation_responses;
          return;
        }
        messages::thp::ThpDeviceProperties properties;
        properties.set_internal_model("T3W1");
        properties.set_protocol_version_major(2);
        properties.set_protocol_version_minor(1);
        properties.add_pairing_methods(messages::thp::CodeEntry);
        std::string serialized;
        EXPECT_TRUE(properties.SerializeToString(&serialized));
        m_device_crypto.set_device_properties(Bytes(serialized.begin(), serialized.end()));
        Bytes payload = frame.payload;
        payload.push_back(0x12);
        payload.push_back(0x34);
        payload.insert(payload.end(), serialized.begin(), serialized.end());
        queue_frame(Frame{CTRL_ALLOC_RESPONSE, THP_BROADCAST_CHANNEL, payload});
        return;
      }
      if (drop_acks)
      {
        --drop_acks;
        m_dropped_frame = frame;
        return;
      }
      if (m_dropped_frame)
      {
        EXPECT_EQ(m_dropped_frame->control, frame.control);
        EXPECT_EQ(m_dropped_frame->channel_id, frame.channel_id);
        EXPECT_EQ(m_dropped_frame->payload, frame.payload);
        m_dropped_frame.reset();
      }
      ASSERT_EQ(0x1234, frame.channel_id);
      ASSERT_TRUE(frame.is_data());
      if (inject_channel_error && frame.data_type() == CTRL_ENCRYPTED_TRANSPORT)
      {
        inject_channel_error = false;
        queue_frame(Frame{CTRL_TRANSPORT_ERROR, frame.channel_id, {2}});
        return;
      }
      EXPECT_EQ(m_host_sequence, frame.sequence());
      m_host_sequence = !m_host_sequence;
      queue_frame(Frame{make_ack(frame.sequence()), frame.channel_id, {}});

      if (frame.data_type() == CTRL_HANDSHAKE_INIT_REQUEST)
      {
        EXPECT_EQ(33u, frame.payload.size());
        queue_device_data(CTRL_HANDSHAKE_INIT_RESPONSE, m_device_crypto.initiation_response(frame.payload));
        return;
      }
      if (frame.data_type() == CTRL_HANDSHAKE_COMPLETION_REQUEST)
      {
        queue_device_data(CTRL_HANDSHAKE_COMPLETION_RESPONSE,
                          m_device_crypto.completion_response(frame.payload, m_already_paired));
        return;
      }
      ASSERT_EQ(CTRL_ENCRYPTED_TRANSPORT, frame.data_type());
      last_application_message = m_device_crypto.request_cipher().open(frame.payload.data(), frame.payload.size());
      ASSERT_GE(last_application_message.size(), 3u);
      const uint8_t session = last_application_message[0];
      const uint16_t type = read_be16(last_application_message.data() + 1);
      if (type == messages::thp::ThpMessageType_ThpEndRequest)
      {
        end_seen = true;
        queue_protobuf(session, messages::thp::ThpMessageType_ThpEndResponse,
                       messages::thp::ThpEndResponse{});
      }
      else if (type == messages::MessageType_ThpCreateNewSession)
      {
        queue_protobuf(session, messages::MessageType_Success, messages::common::Success{});
      }
      else if (type == messages::thp::ThpMessageType_ThpPairingRequest)
      {
        queue_protobuf(session, messages::MessageType_ButtonRequest, messages::common::ButtonRequest{});
      }
      else if (type == messages::MessageType_ButtonAck)
      {
        queue_protobuf(session, messages::thp::ThpMessageType_ThpPairingRequestApproved,
                       messages::thp::ThpPairingRequestApproved{});
      }
      else if (type == messages::thp::ThpMessageType_ThpSelectMethod)
      {
        const Key32 commitment = sha256(m_pairing_secret.data(), m_pairing_secret.size());
        messages::thp::ThpCodeEntryCommitment response;
        response.set_commitment(commitment.data(), commitment.size());
        queue_protobuf(session, messages::thp::ThpMessageType_ThpCodeEntryCommitment, response);
      }
      else if (type == messages::thp::ThpMessageType_ThpCodeEntryChallenge)
      {
        messages::thp::ThpCodeEntryChallenge challenge;
        ASSERT_TRUE(challenge.ParseFromArray(last_application_message.data() + 3,
                                             last_application_message.size() - 3));
        pairing_code = derive_pairing_code(m_device_crypto.handshake_hash(),
          m_pairing_secret.data(), m_pairing_secret.size(), challenge.challenge().data(),
          challenge.challenge().size());
        const Key32 generator = cpace_generator(pairing_code,
          Bytes(m_device_crypto.handshake_hash().begin(), m_device_crypto.handshake_hash().end()));
        const Key32 cpace_public = x25519(m_cpace_private, generator);
        messages::thp::ThpCodeEntryCpaceTrezor response;
        response.set_cpace_trezor_public_key(cpace_public.data(), cpace_public.size());
        queue_protobuf(session, messages::thp::ThpMessageType_ThpCodeEntryCpaceTrezor, response);
      }
      else if (type == messages::thp::ThpMessageType_ThpCodeEntryCpaceHostTag)
      {
        messages::thp::ThpCodeEntryCpaceHostTag host_tag;
        ASSERT_TRUE(host_tag.ParseFromArray(last_application_message.data() + 3,
                                            last_application_message.size() - 3));
        EXPECT_EQ(32u, host_tag.cpace_host_public_key().size());
        Key32 host_public{};
        std::copy_n(host_tag.cpace_host_public_key().begin(), 32, host_public.begin());
        const Key32 shared = x25519(m_cpace_private, host_public);
        const Key32 expected_tag = sha256(shared.data(), shared.size());
        EXPECT_TRUE(equal_constant_time(expected_tag.data(), host_tag.tag().data(), expected_tag.size()));
        messages::thp::ThpCodeEntrySecret response;
        response.set_secret(m_pairing_secret.data(), m_pairing_secret.size());
        queue_protobuf(session, messages::thp::ThpMessageType_ThpCodeEntrySecret, response);
      }
      else if (type == messages::thp::ThpMessageType_ThpCredentialRequest)
      {
        messages::thp::ThpCredentialResponse response;
        response.set_trezor_static_public_key(m_device_crypto.device_static_public().data(), 32);
        response.set_credential("credential");
        queue_protobuf(session, messages::thp::ThpMessageType_ThpCredentialResponse, response);
      }
      else
      {
        throw exc::ProtocolException("unexpected scripted request");
      }
    }

    ScriptedDeviceCrypto m_device_crypto;
    FrameAssembler m_host_assembler;
    Bytes m_outbound;
    boost::optional<Frame> m_dropped_frame;
    bool m_already_paired = true;
    bool m_host_sequence = false;
    bool m_device_sequence = false;
    Key32 m_cpace_private{};
    std::array<uint8_t, 16> m_pairing_secret{};
  };

  TEST(thp_control, sequence_and_ack_bits_match_specification)
  {
    EXPECT_EQ(0x20, make_ack(0));
    EXPECT_EQ(0x28, make_ack(1));
    EXPECT_EQ(0x10, CTRL_SEQUENCE_BIT);
    EXPECT_EQ(0x08, CTRL_ACK_SEQUENCE_BIT);
    EXPECT_EQ(0xe7, CTRL_DATA_MASK);
  }

  TEST(thp_framing, round_trip_packet_boundaries)
  {
    for (const size_t size : {size_t(0), size_t(1), size_t(54), size_t(55), size_t(56),
                              size_t(115), size_t(116), size_t(117), size_t(200), size_t(4096)})
    {
      Bytes payload(size);
      for (size_t i = 0; i < size; ++i)
        payload[i] = static_cast<uint8_t>(i);
      const Bytes wire = encode_frame(CTRL_ENCRYPTED_TRANSPORT | CTRL_SEQUENCE_BIT,
                                      0x1234, payload.data(), payload.size());
      ASSERT_EQ(0u, wire.size() % THP_PACKET_SIZE);
      FrameAssembler assembler;
      Frame decoded;
      size_t completed = 0;
      for (size_t offset = 0; offset < wire.size(); offset += THP_PACKET_SIZE)
      {
        const auto result = assembler.feed(wire.data() + offset, THP_PACKET_SIZE, decoded);
        ASSERT_NE(FrameAssembler::Result::DISCARDED, result) << "payload size " << size;
        completed += result == FrameAssembler::Result::COMPLETE;
      }
      ASSERT_EQ(1u, completed) << "payload size " << size;
      EXPECT_EQ(CTRL_ENCRYPTED_TRANSPORT | CTRL_SEQUENCE_BIT, decoded.control);
      EXPECT_EQ(0x1234, decoded.channel_id);
      EXPECT_EQ(payload, decoded.payload);
    }
  }

  TEST(thp_framing, continuation_control_is_exactly_0x80)
  {
    const Bytes payload(200, 0x5a);
    const Bytes wire = encode_frame(CTRL_ENCRYPTED_TRANSPORT | CTRL_SEQUENCE_BIT,
                                    0xabcd, payload.data(), payload.size());
    ASSERT_GT(wire.size(), THP_PACKET_SIZE);
    for (size_t offset = THP_PACKET_SIZE; offset < wire.size(); offset += THP_PACKET_SIZE)
      EXPECT_EQ(CTRL_CONTINUATION, wire[offset]);
  }

  TEST(thp_framing, invalid_crc_is_discarded)
  {
    Bytes payload(100, 0x42);
    Bytes wire = encode_frame(CTRL_PING, 1, payload.data(), payload.size());
    wire[20] ^= 1;
    FrameAssembler assembler;
    Frame decoded;
    size_t completed = 0;
    for (size_t offset = 0; offset < wire.size(); offset += THP_PACKET_SIZE)
    {
      const auto result = assembler.feed(wire.data() + offset, THP_PACKET_SIZE, decoded);
      ASSERT_NE(FrameAssembler::Result::COMPLETE, result);
    }
    EXPECT_EQ(0u, completed);
  }

  TEST(thp_framing, new_initiation_abandons_partial_frame)
  {
    const Bytes payload(200, 0x42);
    const Bytes first = encode_frame(CTRL_ENCRYPTED_TRANSPORT, 1, payload.data(), payload.size());
    const Bytes second = encode_frame(CTRL_PING, 2, nullptr, 0);
    FrameAssembler assembler;
    Frame decoded;
    EXPECT_EQ(FrameAssembler::Result::NEED_MORE,
              assembler.feed(first.data(), THP_PACKET_SIZE, decoded));
    EXPECT_EQ(FrameAssembler::Result::COMPLETE,
              assembler.feed(second.data(), THP_PACKET_SIZE, decoded));
    EXPECT_EQ(CTRL_PING, decoded.control);
    EXPECT_EQ(2, decoded.channel_id);
    EXPECT_TRUE(decoded.payload.empty());
  }

  TEST(thp_cpace, official_generator_vector)
  {
    const Bytes ci = from_hex("6f630b425f726573706f6e6465720b415f696e69746961746f72");
    const Bytes sid = from_hex("7e4b4791d6a8ef019b936c79fb7f2c57");
    const Key32 generator = cpace_generator("Password", ci, sid);
    EXPECT_EQ("64e8099e3ea682cfdc5cb665c057ebb514d06bf23ebc9f743b51b82242327074",
              to_hex(generator));
  }

  TEST(thp_cpace, high_bit_inputs_match_reference)
  {
    Key32 input{};
    input.fill(0xff);
    EXPECT_EQ("1e5942dd97c756040d27755f1e5b11349cd47d796c45d07052f7e5b11541c349",
              to_hex(elligator2(input)));
    input.fill(0);
    input[0] = 0x80;
    EXPECT_EQ("1594ecb509257b6d42c95e9b50b2d72694ecb509257b6d42c95e9b50b2d72614",
              to_hex(elligator2(input)));
  }

  TEST(thp_cpace, both_sides_derive_same_secret)
  {
    const Key32 handshake_hash = key_from_hex(HOST_STATIC_PRIVATE);
    const Key32 host_private = key_from_hex(HOST_EPHEMERAL_PRIVATE);
    const Key32 device_private = key_from_hex(HOST_STATIC_PRIVATE);
    const Key32 generator = cpace_generator("123456", Bytes(handshake_hash.begin(), handshake_hash.end()));
    const Key32 device_public = x25519(device_private, generator);
    const CpaceResult host = cpace_host("123456", handshake_hash, device_public, &host_private);
    const Key32 device_shared = x25519(device_private, host.public_key);
    EXPECT_EQ(host.shared_secret, device_shared);
    EXPECT_THROW(cpace_host("123", handshake_hash, device_public), std::invalid_argument);
    EXPECT_THROW(cpace_host("123456", handshake_hash, Key32{}), exc::SecurityException);
  }

  TEST(thp_credentials, reconnect_match_and_persistence)
  {
    Credential credential;
    credential.trezor_public_key = key_from_hex(DEVICE_STATIC_PUBLIC);
    credential.host_private_key = key_from_hex(HOST_STATIC_PRIVATE);
    credential.host_public_key = x25519_base(credential.host_private_key);
    credential.credential = from_hex("deadbeef");

    const auto path = boost::filesystem::temp_directory_path() /
      boost::filesystem::unique_path("monero-thp-credentials-%%%%-%%%%");
    {
      CredentialStore store;
      store.upsert(credential);
      store.save(path.string());
    }
    {
      CredentialStore store;
      store.load(path.string());
      const Bytes response = from_hex(INITIATION_RESPONSE);
      Key32 ephemeral{}, masked{};
      std::copy_n(response.begin(), 32, ephemeral.begin());
      Bytes mask_input;
      mask_input.insert(mask_input.end(), credential.trezor_public_key.begin(), credential.trezor_public_key.end());
      mask_input.insert(mask_input.end(), ephemeral.begin(), ephemeral.end());
      masked = x25519(sha256(mask_input), credential.trezor_public_key);
      const Credential *match = store.find_matching(ephemeral, masked);
      ASSERT_NE(nullptr, match);
      EXPECT_EQ(credential.credential, match->credential);
      EXPECT_EQ(credential.host_private_key, match->host_private_key);
    }
    {
      // Claim a second entry without supplying it. Loading must fail after the
      // first complete entry has already been parsed, without exposing either.
      std::fstream stream(path.string(), std::ios::in | std::ios::out | std::ios::binary);
      ASSERT_TRUE(stream);
      stream.seekp(8);
      stream.put(2);
      ASSERT_TRUE(stream);
    }
    {
      CredentialStore store;
      EXPECT_THROW(store.load(path.string()), exc::SecurityException);
      EXPECT_TRUE(store.entries().empty());
    }
    boost::filesystem::remove(path);
  }

  TEST(thp_noise, official_python_interoperability_vector)
  {
    Credential credential;
    credential.trezor_public_key = key_from_hex(DEVICE_STATIC_PUBLIC);
    credential.host_private_key = key_from_hex(HOST_STATIC_PRIVATE);
    credential.host_public_key = x25519_base(credential.host_private_key);
    credential.credential = from_hex("deadbeef");
    CredentialStore store;
    store.upsert(credential);

    NoiseHandshake handshake(from_hex(DEVICE_PROPERTIES));
    const Key32 ephemeral = key_from_hex(HOST_EPHEMERAL_PRIVATE);
    EXPECT_EQ("7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f1301",
              to_hex(handshake.write_initiation_request(&ephemeral)));
    EXPECT_EQ("94846140904ea720c2f6411a5c6532a898d71ca06315611b6e0b1a1752fd6549b33940996b3d3b332b0a24d0e38f4ec11d09c7fc321e494c11e198bd274a434d2fcb5c8f2c40",
              to_hex(handshake.write_completion_request(from_hex(INITIATION_RESPONSE), store)));
    EXPECT_EQ("d561955caa0f2f744fe9392ad7a7f1aa205abd2338040f612ea1d81d570d046c",
              to_hex(handshake.handshake_hash()));
    EXPECT_EQ(PairingState::PAIRED,
              handshake.read_completion_response(from_hex("b12f728a9b22cd4f859252b92b19da7009")));
    EXPECT_TRUE(handshake.credential_offered());
    EXPECT_FALSE(handshake.credential_rejected());
    EXPECT_EQ("6212858f865a801849a2d8632a9b77cdc04ed72b35",
              to_hex(handshake.request_cipher().seal("hello", 5)));
  }

  TEST(thp_noise, unknown_device_must_pair)
  {
    NoiseHandshake handshake(from_hex(DEVICE_PROPERTIES));
    const Key32 ephemeral = key_from_hex(HOST_EPHEMERAL_PRIVATE);
    const Key32 host_private = key_from_hex(HOST_STATIC_PRIVATE);
    const CredentialStore empty;
    handshake.write_initiation_request(&ephemeral);
    EXPECT_EQ("94846140904ea720c2f6411a5c6532a898d71ca06315611b6e0b1a1752fd6549b33940996b3d3b332b0a24d0e38f4ec1dfba3942ff3f3d3f115cd277d697667a",
              to_hex(handshake.write_completion_request(from_hex(INITIATION_RESPONSE), empty, &host_private)));
    EXPECT_EQ(PairingState::UNPAIRED,
              handshake.read_completion_response(from_hex("b0b0ab06b5ef61f674bb74cf25eeb69354")));
    EXPECT_FALSE(handshake.credential_offered());
  }

  TEST(thp_noise, unknown_device_cannot_claim_paired)
  {
    NoiseHandshake handshake(from_hex(DEVICE_PROPERTIES));
    const Key32 ephemeral = key_from_hex(HOST_EPHEMERAL_PRIVATE);
    const Key32 host_private = key_from_hex(HOST_STATIC_PRIVATE);
    const CredentialStore empty;
    handshake.write_initiation_request(&ephemeral);
    handshake.write_completion_request(from_hex(INITIATION_RESPONSE), empty, &host_private);
    EXPECT_THROW(handshake.read_completion_response(from_hex("b12f728a9b22cd4f859252b92b19da7009")),
                 exc::SecurityException);
  }

  TEST(thp_protocol, paired_channel_and_derived_session)
  {
    const auto path = boost::filesystem::temp_directory_path() /
      boost::filesystem::unique_path("monero-thp-protocol-%%%%-%%%%");
    {
      CredentialStore store;
      store.upsert(test_credential());
      store.save(path.string());
    }

    ProtocolConfig config;
    config.credential_store_path = path.string();
    ProtocolAutoDetect protocol(config);
    ScriptedTransport transport;
    transport.drop_allocation_responses = 1; // Force allocation retransmission.
    transport.drop_acks = 1; // Force an identical sealed-frame retransmission.
    protocol.session_begin(transport);
    EXPECT_STREQ("v2", protocol.selected_protocol());
    EXPECT_TRUE(transport.end_seen);
    EXPECT_TRUE(protocol.needs_new_session());

    protocol.start_new_session();
    messages::thp::ThpCreateNewSession request;
    request.set_passphrase("");
    protocol.write(transport, request);
    std::shared_ptr<google::protobuf::Message> response;
    messages::MessageType response_type;
    protocol.read(transport, response, &response_type);
    EXPECT_EQ(messages::MessageType_Success, response_type);
    EXPECT_NE(nullptr, std::dynamic_pointer_cast<messages::common::Success>(response));
    protocol.finish_new_session();
    EXPECT_FALSE(protocol.needs_new_session());
    ASSERT_GE(transport.last_application_message.size(), 3u);
    EXPECT_EQ(1, transport.last_application_message[0]);
    EXPECT_EQ(messages::MessageType_ThpCreateNewSession,
              read_be16(transport.last_application_message.data() + 1));

    transport.inject_channel_error = true;
    EXPECT_THROW(protocol.write(transport, request), exc::SessionException);
    EXPECT_TRUE(protocol.needs_new_session());
    protocol.ensure_channel();
    EXPECT_TRUE(protocol.needs_new_session());

    protocol.session_end(transport);
    boost::filesystem::remove(path);
  }

  TEST(thp_protocol, first_pairing_and_credential_issuance)
  {
    const auto path = boost::filesystem::temp_directory_path() /
      boost::filesystem::unique_path("monero-thp-first-pairing-%%%%-%%%%");
    ScriptedTransport transport(false);
    ProtocolConfig config;
    config.credential_store_path = path.string();
    config.pairing_prompt = [&transport]() -> boost::optional<epee::wipeable_string> {
      EXPECT_EQ(6u, transport.pairing_code.size());
      return epee::wipeable_string(transport.pairing_code);
    };

    ProtocolV2 protocol(config);
    AllocatedChannel allocation;
    allocation.channel_id = 0x1234;
    allocation.device_properties = from_hex(DEVICE_PROPERTIES);
    allocation.properties.set_internal_model("T3W1");
    allocation.properties.set_protocol_version_major(2);
    allocation.properties.set_protocol_version_minor(1);
    allocation.properties.add_pairing_methods(messages::thp::CodeEntry);
    protocol.adopt_allocation(allocation);

    protocol.session_begin(transport);
    EXPECT_TRUE(transport.end_seen);
    EXPECT_EQ(6u, transport.pairing_code.size());
    EXPECT_TRUE(boost::filesystem::exists(path));
    CredentialStore store;
    store.load(path.string());
    EXPECT_EQ(1u, store.entries().size());
    protocol.session_end(transport);
    boost::filesystem::remove(path);
  }

}}
