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

#ifndef MONERO_TREZOR_THP_PROTOCOL_H
#define MONERO_TREZOR_THP_PROTOCOL_H

#include "../transport.hpp"
#include "../messages/messages-thp.pb.h"
#include "framing.hpp"
#include "noise.hpp"

#include <deque>
#include <functional>
#include <map>

namespace hw { namespace trezor { namespace thp {

  struct ProtocolV1Detected : exc::ProtocolException {
    ProtocolV1Detected() : exc::ProtocolException("Legacy Trezor protocol-v1 detected") {}
  };

  struct AllocatedChannel {
    uint16_t channel_id = 0;
    Bytes device_properties;
    messages::thp::ThpDeviceProperties properties;
  };

  AllocatedChannel allocate_channel(Transport &transport, unsigned int timeout_ms = 1000);

  struct ProtocolConfig {
    std::string host_name = "Monero Wallet";
    std::string app_name = "monero-wallet";
    std::string credential_store_path;
    std::function<boost::optional<epee::wipeable_string>()> pairing_prompt;
  };

  // Device-layer session control used by device_trezor_base without exposing
  // transport internals to the wallet API.
  class SessionControl {
  public:
    virtual ~SessionControl() = default;
    virtual bool is_thp() const = 0;
    virtual void ensure_channel() = 0;
    virtual bool needs_new_session() const = 0;
    virtual void start_new_session() = 0;
    virtual void finish_new_session() = 0;
    virtual void reset_new_session() = 0;
  };

  class ProtocolV2 : public Protocol, public SessionControl {
  public:
    ProtocolV2();
    explicit ProtocolV2(const ProtocolConfig &config);
    ~ProtocolV2() override;

    void configure(const ProtocolConfig &config) { m_config = config; }
    void adopt_allocation(const AllocatedChannel &allocation);

    void session_begin(Transport &transport) override;
    void session_end(Transport &transport) override;
    void write(Transport &transport, const google::protobuf::Message &request) override;
    void read(Transport &transport, std::shared_ptr<google::protobuf::Message> &message,
              messages::MessageType *message_type = nullptr) override;

    bool is_thp() const override { return true; }
    void ensure_channel() override;
    bool needs_new_session() const override { return !m_session_created; }
    void start_new_session() override;
    void finish_new_session() override;
    void reset_new_session() override;

  private:
    struct TransportError {
      uint8_t code;
    };

    void reset_state();
    void write_frame(Transport &transport, const Frame &frame);
    Frame read_frame(Transport &transport, unsigned int timeout_ms = 0);
    void send_data(Transport &transport, uint8_t data_type, const Bytes &payload);
    Frame read_data(Transport &transport, uint8_t expected_type);
    void send_ack(Transport &transport, uint16_t channel_id, uint8_t sequence);
    void read_ack(Transport &transport, const Frame &sent);

    std::shared_ptr<google::protobuf::Message> call(
        Transport &transport, const google::protobuf::Message &request, int expected_type);
    void pair_code_entry(Transport &transport);
    void request_credential(Transport &transport);
    void finish_secure_channel(Transport &transport);

    ProtocolConfig m_config;
    Transport *m_transport = nullptr;
    CredentialStore m_credentials;
    std::unique_ptr<NoiseHandshake> m_handshake;
    AllocatedChannel m_allocation;
    bool m_secure = false;
    bool m_send_sequence = false;
    bool m_receive_sequence = false;

    uint8_t m_session_id = 0;
    uint8_t m_next_session_id = 0;
    bool m_session_created = false;
    using QueuedMessage = std::pair<uint16_t, std::shared_ptr<google::protobuf::Message>>;
    std::map<uint8_t, std::deque<QueuedMessage>> m_session_queue;
  };

  class ProtocolAutoDetect : public Protocol, public SessionControl {
  public:
    ProtocolAutoDetect();
    explicit ProtocolAutoDetect(const ProtocolConfig &config);
    ~ProtocolAutoDetect() override = default;

    void configure(const ProtocolConfig &config) { m_config = config; }
    const char *selected_protocol() const { return m_selected; }

    void session_begin(Transport &transport) override;
    void session_end(Transport &transport) override;
    void write(Transport &transport, const google::protobuf::Message &request) override;
    void read(Transport &transport, std::shared_ptr<google::protobuf::Message> &message,
              messages::MessageType *message_type = nullptr) override;

    bool is_thp() const override;
    void ensure_channel() override;
    bool needs_new_session() const override;
    void start_new_session() override;
    void finish_new_session() override;
    void reset_new_session() override;

  private:
    ProtocolConfig m_config;
    std::shared_ptr<Protocol> m_actual;
    std::shared_ptr<ProtocolV2> m_v2;
    const char *m_selected = "unknown";
  };

}}}

#endif // MONERO_TREZOR_THP_PROTOCOL_H
