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

#ifndef MONERO_TREZOR_THP_FRAMING_H
#define MONERO_TREZOR_THP_FRAMING_H

#include "crypto.hpp"

namespace hw { namespace trezor { namespace thp {

  constexpr size_t THP_PACKET_SIZE = 64;
  constexpr size_t THP_INIT_HEADER_SIZE = 5;
  constexpr size_t THP_CONT_HEADER_SIZE = 3;
  constexpr size_t THP_CRC_SIZE = 4;
  constexpr size_t THP_MAX_PAYLOAD_SIZE = 0xffff - THP_CRC_SIZE;

  constexpr uint8_t CTRL_CONTINUATION = 0x80;
  constexpr uint8_t CTRL_ACK = 0x20;
  constexpr uint8_t CTRL_ALLOC_REQUEST = 0x40;
  constexpr uint8_t CTRL_ALLOC_RESPONSE = 0x41;
  constexpr uint8_t CTRL_TRANSPORT_ERROR = 0x42;
  constexpr uint8_t CTRL_PING = 0x43;
  constexpr uint8_t CTRL_PONG = 0x44;
  constexpr uint8_t CTRL_CODEC_V1 = 0x3f;

  constexpr uint8_t CTRL_HANDSHAKE_INIT_REQUEST = 0x00;
  constexpr uint8_t CTRL_HANDSHAKE_INIT_RESPONSE = 0x01;
  constexpr uint8_t CTRL_HANDSHAKE_COMPLETION_REQUEST = 0x02;
  constexpr uint8_t CTRL_HANDSHAKE_COMPLETION_RESPONSE = 0x03;
  constexpr uint8_t CTRL_ENCRYPTED_TRANSPORT = 0x04;

  constexpr uint8_t CTRL_DATA_MASK = 0xe7;
  constexpr uint8_t CTRL_DATA_DETECT_MASK = 0xe0;
  constexpr uint8_t CTRL_SEQUENCE_BIT = 0x10;
  constexpr uint8_t CTRL_ACK_SEQUENCE_BIT = 0x08;
  constexpr uint8_t CTRL_ACK_MASK = 0xf7;

  constexpr uint16_t THP_BROADCAST_CHANNEL = 0xffff;

  struct Frame {
    uint8_t control = 0;
    uint16_t channel_id = 0;
    Bytes payload;

    bool is_data() const { return (control & CTRL_DATA_DETECT_MASK) == 0; }
    bool is_ack() const { return (control & CTRL_ACK_MASK) == CTRL_ACK; }
    bool has_sequence() const { return is_data(); }
    uint8_t sequence() const { return (control & CTRL_SEQUENCE_BIT) ? 1 : 0; }
    uint8_t ack_sequence() const { return (control & CTRL_ACK_SEQUENCE_BIT) ? 1 : 0; }
    uint8_t data_type() const { return control & CTRL_DATA_MASK; }
  };

  uint8_t make_ack(uint8_t sequence);
  uint16_t read_be16(const uint8_t *p);
  uint32_t read_be32(const uint8_t *p);
  void write_be16(uint8_t *p, uint16_t value);
  void write_be32(uint8_t *p, uint32_t value);

  // Encode one THP frame into padded 64-byte USB packets.
  Bytes encode_frame(uint8_t control, uint16_t channel_id,
                     const void *payload, size_t payload_size);
  inline Bytes encode_frame(const Frame &frame)
  {
    return encode_frame(frame.control, frame.channel_id,
                        frame.payload.data(), frame.payload.size());
  }

  class FrameAssembler {
  public:
    enum class Result {
      NEED_MORE,
      COMPLETE,
      DISCARDED,
    };

    // Feed exactly one 64-byte packet. A new initiation packet abandons an
    // incomplete frame, as required by the specification. Invalid CRCs and
    // stray continuation packets are discarded without throwing.
    Result feed(const void *packet, size_t packet_size, Frame &frame);
    void reset();

  private:
    Result start_packet(const uint8_t *packet, size_t packet_size, Frame &frame);
    Result finish(Frame &frame);

    bool m_active = false;
    uint8_t m_control = 0;
    uint16_t m_channel_id = 0;
    size_t m_declared_size = 0;
    Bytes m_buffer;
  };

}}}

#endif // MONERO_TREZOR_THP_FRAMING_H
