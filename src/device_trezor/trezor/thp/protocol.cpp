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

#include "protocol.hpp"
#include "../exceptions.hpp"
#include "../messages/messages-common.pb.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <thread>

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "device.trezor.thp"

namespace hw { namespace trezor { namespace thp {
namespace {

  constexpr unsigned int ACK_TIMEOUT_MS = 500;
  constexpr unsigned int MAX_RETRANSMISSIONS = 20;
  constexpr size_t MAX_QUEUED_MESSAGES = 16;

  void append(Bytes &out, const void *data, size_t size)
  {
    if (!size)
      return;
    const auto *p = static_cast<const uint8_t *>(data);
    out.insert(out.end(), p, p + size);
  }

  bool env_enabled(const char *name)
  {
    const char *value = std::getenv(name);
    return value && std::strcmp(value, "1") == 0;
  }

  [[noreturn]] void throw_transport_error(const Frame &frame)
  {
    if (frame.payload.size() != 1)
      throw exc::ProtocolException("THP: malformed transport error");
    const uint8_t code = frame.payload[0];
    switch (code)
    {
      case 1: throw exc::CommunicationException("THP: transport busy");
      case 2: throw exc::SessionException("THP: channel is no longer allocated");
      case 3: throw exc::SecurityException("THP: device rejected message authentication");
      case 5: throw exc::CommunicationException("THP: device is locked");
      default: throw exc::ProtocolException("THP: unknown transport error " + std::to_string(code));
    }
  }

  template<typename T>
  std::shared_ptr<T> message_cast(const std::shared_ptr<google::protobuf::Message> &message)
  {
    auto result = std::dynamic_pointer_cast<T>(message);
    if (!result)
      throw exc::ProtocolException("THP: unexpected protobuf response");
    return result;
  }

} // namespace

  AllocatedChannel allocate_channel(Transport &transport, unsigned int timeout_ms)
  {
    Key32 nonce32 = random_key();
    Bytes nonce(nonce32.begin(), nonce32.begin() + 8);
    wipe(nonce32);

    const Frame request{CTRL_ALLOC_REQUEST, THP_BROADCAST_CHANNEL, nonce};
    const Bytes wire = encode_frame(request);
    constexpr unsigned int MAX_ALLOCATION_ATTEMPTS = 3;
    for (unsigned int round = 0; round < MAX_ALLOCATION_ATTEMPTS; ++round)
    {
      for (size_t offset = 0; offset < wire.size(); offset += THP_PACKET_SIZE)
        transport.write_chunk(wire.data() + offset, THP_PACKET_SIZE);

      try
      {
        FrameAssembler assembler;
        for (size_t attempt = 0; attempt < 32; ++attempt)
        {
          uint8_t packet[THP_PACKET_SIZE];
          if (transport.read_chunk(packet, sizeof(packet), timeout_ms) != sizeof(packet))
            throw exc::CommunicationException("THP: short channel allocation response");
          if (packet[0] == CTRL_CODEC_V1 && packet[1] == '#' && packet[2] == '#')
            throw ProtocolV1Detected{};

          Frame frame;
          const auto result = assembler.feed(packet, sizeof(packet), frame);
          if (result != FrameAssembler::Result::COMPLETE)
            continue;
          if (frame.control != CTRL_ALLOC_RESPONSE || frame.channel_id != THP_BROADCAST_CHANNEL)
            continue;
          if (frame.payload.size() < 10 ||
              !equal_constant_time(frame.payload.data(), nonce.data(), nonce.size()))
            continue;

          AllocatedChannel allocation;
          allocation.channel_id = read_be16(frame.payload.data() + 8);
          if (allocation.channel_id == 0 || allocation.channel_id >= 0xfff0)
            throw exc::ProtocolException("THP: device allocated a reserved channel ID");
          allocation.device_properties.assign(frame.payload.begin() + 10, frame.payload.end());
          if (!allocation.properties.ParseFromArray(allocation.device_properties.data(),
                                                    allocation.device_properties.size()) ||
              !allocation.properties.IsInitialized())
            throw exc::ProtocolException("THP: malformed device properties");
          if (allocation.properties.protocol_version_major() != 2)
            throw exc::ProtocolException("THP: unsupported secure-channel protocol version");
          wipe(nonce);
          return allocation;
        }
      }
      catch (const exc::TimeoutException &)
      {
        if (round + 1 == MAX_ALLOCATION_ATTEMPTS)
          throw;
        // Allocation has no ABP acknowledgement, so retransmit the probe a
        // few times before considering legacy protocol fallback.
      }
    }
    throw exc::TimeoutException("THP: no matching channel allocation response");
  }

  ProtocolV2::ProtocolV2() = default;

  ProtocolV2::ProtocolV2(const ProtocolConfig &config)
    : m_config(config)
  {
  }

  ProtocolV2::~ProtocolV2()
  {
    reset_state();
  }

  void ProtocolV2::adopt_allocation(const AllocatedChannel &allocation)
  {
    if (!allocation.channel_id)
      throw std::invalid_argument("THP: cannot adopt an unallocated channel");
    m_allocation = allocation;
  }

  void ProtocolV2::reset_state()
  {
    m_handshake.reset();
    m_credentials.clear();
    m_allocation = AllocatedChannel{};
    m_secure = false;
    m_send_sequence = false;
    m_receive_sequence = false;
    m_session_id = 0;
    m_next_session_id = 0;
    m_session_created = false;
    m_session_queue.clear();
  }

  void ProtocolV2::session_end(Transport &)
  {
    reset_state();
    m_transport = nullptr;
  }

  void ProtocolV2::write_frame(Transport &transport, const Frame &frame)
  {
    const Bytes wire = encode_frame(frame);
    for (size_t offset = 0; offset < wire.size(); offset += THP_PACKET_SIZE)
      transport.write_chunk(wire.data() + offset, THP_PACKET_SIZE);
  }

  Frame ProtocolV2::read_frame(Transport &transport, unsigned int timeout_ms)
  {
    FrameAssembler assembler;
    for (;;)
    {
      uint8_t packet[THP_PACKET_SIZE];
      if (transport.read_chunk(packet, sizeof(packet), timeout_ms) != sizeof(packet))
        throw exc::CommunicationException("THP: short USB packet");
      if (packet[0] == CTRL_CODEC_V1 && packet[1] == '#' && packet[2] == '#')
        throw ProtocolV1Detected{};

      Frame frame;
      const auto result = assembler.feed(packet, sizeof(packet), frame);
      if (result == FrameAssembler::Result::COMPLETE)
        return frame;
    }
  }

  void ProtocolV2::send_ack(Transport &transport, uint16_t channel_id, uint8_t sequence)
  {
    write_frame(transport, Frame{make_ack(sequence), channel_id, {}});
  }

  void ProtocolV2::read_ack(Transport &transport, const Frame &sent)
  {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ACK_TIMEOUT_MS);
    for (;;)
    {
      const auto now = std::chrono::steady_clock::now();
      if (now >= deadline)
        throw exc::TimeoutException("THP: timed out waiting for ACK");
      const unsigned int remaining = static_cast<unsigned int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
      const Frame incoming = read_frame(transport, std::max(1u, remaining));
      if (incoming.control == CTRL_TRANSPORT_ERROR)
      {
        if (incoming.payload.size() == 1 && incoming.payload[0] == 1)
          throw TransportError{1};
        throw_transport_error(incoming);
      }
      if (incoming.channel_id != sent.channel_id || !incoming.is_ack() || !incoming.payload.empty())
        continue;
      if (incoming.ack_sequence() == sent.sequence())
        return;
    }
  }

  void ProtocolV2::send_data(Transport &transport, uint8_t data_type, const Bytes &payload)
  {
    Frame sent;
    sent.control = data_type | (m_send_sequence ? CTRL_SEQUENCE_BIT : 0);
    sent.channel_id = m_allocation.channel_id;
    sent.payload = payload;
    m_send_sequence = !m_send_sequence;

    for (unsigned int attempt = 0; attempt <= MAX_RETRANSMISSIONS; ++attempt)
    {
      try
      {
        write_frame(transport, sent);
        read_ack(transport, sent);
        return;
      }
      catch (const TransportError &error)
      {
        if (error.code != 1 || attempt == MAX_RETRANSMISSIONS)
          throw exc::CommunicationException("THP: device remained busy");
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
      }
      catch (const exc::TimeoutException &)
      {
        if (attempt == MAX_RETRANSMISSIONS)
          throw;
      }
    }
  }

  Frame ProtocolV2::read_data(Transport &transport, uint8_t expected_type)
  {
    for (;;)
    {
      const Frame incoming = read_frame(transport);

      if (incoming.control == CTRL_TRANSPORT_ERROR)
        throw_transport_error(incoming);
      if (incoming.channel_id != m_allocation.channel_id || !incoming.is_data())
        continue;

      if (incoming.sequence() != m_receive_sequence)
      {
        // A retransmission of the previous message: ACK it again but do not
        // deliver it to the Noise/application layer twice.
        send_ack(transport, incoming.channel_id, incoming.sequence());
        continue;
      }

      m_receive_sequence = !m_receive_sequence;
      send_ack(transport, incoming.channel_id, incoming.sequence());
      if (incoming.data_type() != expected_type)
        throw exc::ProtocolException("THP: unexpected secure-channel message type");
      return incoming;
    }
  }

  std::shared_ptr<google::protobuf::Message> ProtocolV2::call(
      Transport &transport, const google::protobuf::Message &request, int expected_type)
  {
    write(transport, request);
    for (;;)
    {
      std::shared_ptr<google::protobuf::Message> response;
      messages::MessageType response_type;
      read(transport, response, &response_type);
      if (response_type == messages::MessageType_ButtonRequest)
      {
        messages::common::ButtonAck ack;
        write(transport, ack);
        continue;
      }
      if (response_type == messages::MessageType_Failure)
        throw_failure_exception(dynamic_cast<messages::common::Failure *>(response.get()));
      if (static_cast<int>(response_type) != expected_type)
        throw exc::ProtocolException("THP: unexpected response " + std::to_string(response_type));
      return response;
    }
  }

  void ProtocolV2::session_begin(Transport &transport)
  {
    m_transport = &transport;
    const bool has_allocation = m_allocation.channel_id != 0;
    const AllocatedChannel adopted = m_allocation;
    reset_state();
    if (has_allocation)
      m_allocation = adopted;

    try
    {
      if (!m_allocation.channel_id)
        m_allocation = allocate_channel(transport);
      m_credentials.load(m_config.credential_store_path);
      m_handshake.reset(new NoiseHandshake(m_allocation.device_properties));

      send_data(transport, CTRL_HANDSHAKE_INIT_REQUEST,
                m_handshake->write_initiation_request());
      const Frame initiation = read_data(transport, CTRL_HANDSHAKE_INIT_RESPONSE);
      send_data(transport, CTRL_HANDSHAKE_COMPLETION_REQUEST,
                m_handshake->write_completion_request(initiation.payload, m_credentials));
      const Frame completion = read_data(transport, CTRL_HANDSHAKE_COMPLETION_RESPONSE);
      const PairingState pairing_state = m_handshake->read_completion_response(completion.payload);
      m_secure = true;

      if (m_handshake->credential_rejected())
      {
        MDEBUG("THP credential was rejected; pairing again");
        m_credentials.remove(m_handshake->active_credential().trezor_public_key);
        m_credentials.save(m_config.credential_store_path);
      }

      if (pairing_state == PairingState::UNPAIRED)
      {
        pair_code_entry(transport);
        request_credential(transport);
      }
      finish_secure_channel(transport);
      MINFO("Trezor Host Protocol v2 established on channel " << m_allocation.channel_id);
    }
    catch (...)
    {
      reset_state();
      throw;
    }
  }

  void ProtocolV2::pair_code_entry(Transport &transport)
  {
    const auto &methods = m_allocation.properties.pairing_methods();
    if (std::find(methods.begin(), methods.end(), messages::thp::CodeEntry) == methods.end())
      throw exc::ProtocolException("THP: device does not offer CodeEntry pairing");

    messages::thp::ThpPairingRequest pairing_request;
    pairing_request.set_host_name(m_config.host_name);
    pairing_request.set_app_name(m_config.app_name);
    call(transport, pairing_request, messages::thp::ThpMessageType_ThpPairingRequestApproved);

    messages::thp::ThpSelectMethod select;
    select.set_selected_pairing_method(messages::thp::CodeEntry);
    const auto commitment_message = message_cast<messages::thp::ThpCodeEntryCommitment>(
      call(transport, select, messages::thp::ThpMessageType_ThpCodeEntryCommitment));
    if (commitment_message->commitment().size() != 32)
      throw exc::ProtocolException("THP: malformed pairing commitment");

    std::array<uint8_t, 16> challenge{};
    random_bytes(challenge.data(), challenge.size());
    messages::thp::ThpCodeEntryChallenge challenge_request;
    challenge_request.set_challenge(challenge.data(), challenge.size());
    const auto trezor_cpace_message = message_cast<messages::thp::ThpCodeEntryCpaceTrezor>(
      call(transport, challenge_request, messages::thp::ThpMessageType_ThpCodeEntryCpaceTrezor));
    if (trezor_cpace_message->cpace_trezor_public_key().size() != 32)
      throw exc::ProtocolException("THP: malformed CPace public key");

    if (!m_config.pairing_prompt)
      throw exc::SecurityException("THP: pairing code callback is not configured");
    auto code_container = m_config.pairing_prompt();
    if (!code_container)
      throw exc::SecurityException("THP: pairing was cancelled");
    std::string code(code_container->data(), code_container->size());
    code_container->clear();
    const epee::scope_guard code_cleaner([&code]() {
      if (!code.empty())
        wipe(&code[0], code.size());
    });

    Key32 trezor_cpace_public{};
    std::copy_n(trezor_cpace_message->cpace_trezor_public_key().begin(), 32,
                trezor_cpace_public.begin());
    CpaceResult cpace = cpace_host(code, m_handshake->handshake_hash(), trezor_cpace_public);
    const epee::scope_guard cpace_cleaner([&cpace]() { wipe(cpace.shared_secret); });
    const Key32 tag = sha256(cpace.shared_secret.data(), cpace.shared_secret.size());

    messages::thp::ThpCodeEntryCpaceHostTag host_tag;
    host_tag.set_cpace_host_public_key(cpace.public_key.data(), cpace.public_key.size());
    host_tag.set_tag(tag.data(), tag.size());
    const auto secret_message = message_cast<messages::thp::ThpCodeEntrySecret>(
      call(transport, host_tag, messages::thp::ThpMessageType_ThpCodeEntrySecret));
    const std::string &secret = secret_message->secret();
    if (secret.size() != 16)
      throw exc::ProtocolException("THP: malformed pairing secret");

    const Key32 computed_commitment = sha256(secret.data(), secret.size());
    if (!equal_constant_time(computed_commitment.data(), commitment_message->commitment().data(), 32))
      throw exc::SecurityException("THP: pairing commitment mismatch");
    std::string expected_code = derive_pairing_code(
      m_handshake->handshake_hash(), secret.data(), secret.size(), challenge.data(), challenge.size());
    const epee::scope_guard expected_code_cleaner([&expected_code]() {
      if (!expected_code.empty())
        wipe(&expected_code[0], expected_code.size());
    });
    if (code.size() != expected_code.size() ||
        !equal_constant_time(code.data(), expected_code.data(), code.size()))
      throw exc::SecurityException("THP: incorrect pairing code");

    MINFO("THP CodeEntry pairing succeeded");
  }

  void ProtocolV2::request_credential(Transport &transport)
  {
    Credential &active = m_handshake->active_credential();
    messages::thp::ThpCredentialRequest request;
    request.set_host_static_public_key(active.host_public_key.data(), active.host_public_key.size());
    request.set_autoconnect(false);
    const auto response = message_cast<messages::thp::ThpCredentialResponse>(
      call(transport, request, messages::thp::ThpMessageType_ThpCredentialResponse));
    if (response->trezor_static_public_key().size() != 32 || response->credential().empty() ||
        response->credential().size() > 4096)
      throw exc::ProtocolException("THP: malformed pairing credential");

    std::copy_n(response->trezor_static_public_key().begin(), 32, active.trezor_public_key.begin());
    active.credential.assign(response->credential().begin(), response->credential().end());
    m_credentials.upsert(active);
    m_credentials.save(m_config.credential_store_path);
  }

  void ProtocolV2::finish_secure_channel(Transport &transport)
  {
    messages::thp::ThpEndRequest request;
    call(transport, request, messages::thp::ThpMessageType_ThpEndResponse);
  }

  void ProtocolV2::write(Transport &transport, const google::protobuf::Message &request)
  {
    if (!m_secure)
      throw exc::ProtocolException("THP: write before secure channel establishment");

    try
    {
      const int wire_type = MessageMapper::get_message_wire_number(request);
      std::string serialized;
      if (!request.SerializeToString(&serialized))
        throw exc::EncodingException("THP: protobuf serialization failed");
      const epee::scope_guard serialized_cleaner([&serialized]() {
        if (!serialized.empty())
          wipe(&serialized[0], serialized.size());
      });

      Bytes plaintext;
      plaintext.reserve(3 + serialized.size());
      plaintext.push_back(m_session_id);
      plaintext.push_back(static_cast<uint8_t>(wire_type >> 8));
      plaintext.push_back(static_cast<uint8_t>(wire_type));
      append(plaintext, serialized.data(), serialized.size());
      const Bytes ciphertext = m_handshake->request_cipher().seal(plaintext.data(), plaintext.size());
      wipe(plaintext);
      send_data(transport, CTRL_ENCRYPTED_TRANSPORT, ciphertext);
    }
    catch (...)
    {
      reset_state();
      throw;
    }
  }

  void ProtocolV2::read(Transport &transport, std::shared_ptr<google::protobuf::Message> &message,
                        messages::MessageType *message_type)
  {
    if (!m_secure)
      throw exc::ProtocolException("THP: read before secure channel establishment");

    try
    {
      auto &queued = m_session_queue[m_session_id];
      if (!queued.empty())
      {
        QueuedMessage next = std::move(queued.front());
        queued.pop_front();
        if (message_type)
          *message_type = static_cast<messages::MessageType>(next.first);
        message = std::move(next.second);
        return;
      }

      for (;;)
      {
        const Frame incoming = read_data(transport, CTRL_ENCRYPTED_TRANSPORT);
        const Bytes plaintext = m_handshake->response_cipher().open(
          incoming.payload.data(), incoming.payload.size());
        if (plaintext.size() < 3)
          throw exc::ProtocolException("THP: truncated application message");

        const uint8_t session_id = plaintext[0];
        const uint16_t wire_type = read_be16(plaintext.data() + 1);
        std::shared_ptr<google::protobuf::Message> parsed(MessageMapper::get_message(wire_type));
        if (!parsed->ParseFromArray(plaintext.data() + 3, plaintext.size() - 3))
          throw exc::EncodingException("THP: protobuf parsing failed");

        if (session_id == m_session_id)
        {
          if (message_type)
            *message_type = static_cast<messages::MessageType>(wire_type);
          message = std::move(parsed);
          return;
        }

        auto &other_queue = m_session_queue[session_id];
        if (other_queue.size() >= MAX_QUEUED_MESSAGES)
          throw exc::ProtocolException("THP: too many queued session messages");
        other_queue.emplace_back(wire_type, std::move(parsed));
      }
    }
    catch (...)
    {
      reset_state();
      throw;
    }
  }

  void ProtocolV2::ensure_channel()
  {
    if (!m_secure)
    {
      if (!m_transport)
        throw exc::ProtocolException("THP: no transport available for channel recovery");
      session_begin(*m_transport);
    }
  }

  void ProtocolV2::start_new_session()
  {
    if (!m_secure)
      throw exc::ProtocolException("THP: cannot create a session before pairing");
    m_next_session_id = m_next_session_id == 0xff ? 1 : m_next_session_id + 1;
    m_session_id = m_next_session_id;
    m_session_created = false;
  }

  void ProtocolV2::finish_new_session()
  {
    if (!m_session_id)
      throw exc::ProtocolException("THP: no new session was started");
    m_session_created = true;
  }

  void ProtocolV2::reset_new_session()
  {
    m_session_id = 0;
    m_session_created = false;
    m_session_queue.clear();
  }

  ProtocolAutoDetect::ProtocolAutoDetect() = default;

  ProtocolAutoDetect::ProtocolAutoDetect(const ProtocolConfig &config)
    : m_config(config)
  {
  }

  void ProtocolAutoDetect::session_begin(Transport &transport)
  {
    m_actual.reset();
    m_v2.reset();
    m_selected = "unknown";

    const bool force_v1 = env_enabled("TREZOR_FORCE_V1");
    const bool force_thp = env_enabled("TREZOR_FORCE_THP");
    if (force_v1 && force_thp)
      throw std::invalid_argument("TREZOR_FORCE_V1 and TREZOR_FORCE_THP are mutually exclusive");

    AllocatedChannel allocation;
    if (!force_v1)
    {
      try
      {
        allocation = allocate_channel(transport);
      }
      catch (const ProtocolV1Detected &)
      {
        if (force_thp)
          throw;
        MDEBUG("Legacy Trezor protocol detected");
      }
      catch (const exc::TimeoutException &)
      {
        if (force_thp)
          throw;
        MDEBUG("THP probe timed out; trying legacy Trezor protocol");
      }
    }

    if (force_v1 || !allocation.channel_id)
    {
      m_actual = std::make_shared<ProtocolV1>();
      m_selected = "v1";
      return;
    }

    m_v2 = std::make_shared<ProtocolV2>(m_config);
    m_v2->adopt_allocation(allocation);
    m_v2->session_begin(transport);
    m_actual = m_v2;
    m_selected = "v2";
  }

  void ProtocolAutoDetect::session_end(Transport &transport)
  {
    auto actual = std::move(m_actual);
    m_v2.reset();
    m_selected = "unknown";
    if (actual)
      actual->session_end(transport);
  }

  void ProtocolAutoDetect::write(Transport &transport, const google::protobuf::Message &request)
  {
    if (!m_actual)
      throw exc::ProtocolException("Trezor protocol has not been selected");
    m_actual->write(transport, request);
  }

  void ProtocolAutoDetect::read(Transport &transport,
      std::shared_ptr<google::protobuf::Message> &message, messages::MessageType *message_type)
  {
    if (!m_actual)
      throw exc::ProtocolException("Trezor protocol has not been selected");
    m_actual->read(transport, message, message_type);
  }

  bool ProtocolAutoDetect::is_thp() const
  {
    return m_v2 && m_actual == m_v2;
  }

  void ProtocolAutoDetect::ensure_channel()
  {
    if (is_thp())
      m_v2->ensure_channel();
  }

  bool ProtocolAutoDetect::needs_new_session() const
  {
    return is_thp() && m_v2->needs_new_session();
  }

  void ProtocolAutoDetect::start_new_session()
  {
    if (is_thp())
      m_v2->start_new_session();
  }

  void ProtocolAutoDetect::finish_new_session()
  {
    if (is_thp())
      m_v2->finish_new_session();
  }

  void ProtocolAutoDetect::reset_new_session()
  {
    if (m_v2)
      m_v2->reset_new_session();
  }

}}}
