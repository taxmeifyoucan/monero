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

#include "framing.hpp"

#include <boost/crc.hpp>

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace hw { namespace trezor { namespace thp {
namespace {

  uint32_t crc32(const uint8_t *data, size_t size)
  {
    boost::crc_32_type crc;
    crc.process_bytes(data, size);
    return crc.checksum();
  }

  void append(Bytes &out, const void *data, size_t size)
  {
    if (!size)
      return;
    const auto *p = static_cast<const uint8_t *>(data);
    out.insert(out.end(), p, p + size);
  }

} // namespace

  uint8_t make_ack(uint8_t sequence)
  {
    return CTRL_ACK | (sequence ? CTRL_ACK_SEQUENCE_BIT : 0);
  }

  uint16_t read_be16(const uint8_t *p)
  {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | p[1]);
  }

  uint32_t read_be32(const uint8_t *p)
  {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
  }

  void write_be16(uint8_t *p, uint16_t value)
  {
    p[0] = static_cast<uint8_t>(value >> 8);
    p[1] = static_cast<uint8_t>(value);
  }

  void write_be32(uint8_t *p, uint32_t value)
  {
    p[0] = static_cast<uint8_t>(value >> 24);
    p[1] = static_cast<uint8_t>(value >> 16);
    p[2] = static_cast<uint8_t>(value >> 8);
    p[3] = static_cast<uint8_t>(value);
  }

  Bytes encode_frame(uint8_t control, uint16_t channel_id,
                     const void *payload, size_t payload_size)
  {
    if (control & CTRL_CONTINUATION)
      throw std::invalid_argument("THP initiation control byte has continuation bit set");
    if (payload_size > THP_MAX_PAYLOAD_SIZE)
      throw std::invalid_argument("THP payload exceeds 16-bit framing limit");

    const uint16_t declared_size = static_cast<uint16_t>(payload_size + THP_CRC_SIZE);
    Bytes checked;
    checked.reserve(THP_INIT_HEADER_SIZE + payload_size);
    checked.push_back(control);
    checked.push_back(static_cast<uint8_t>(channel_id >> 8));
    checked.push_back(static_cast<uint8_t>(channel_id));
    checked.resize(THP_INIT_HEADER_SIZE);
    write_be16(checked.data() + 3, declared_size);
    append(checked, payload, payload_size);

    const uint32_t checksum = crc32(checked.data(), checked.size());
    uint8_t checksum_bytes[THP_CRC_SIZE];
    write_be32(checksum_bytes, checksum);
    append(checked, checksum_bytes, sizeof(checksum_bytes));

    Bytes output;
    size_t offset = THP_INIT_HEADER_SIZE;
    bool first = true;
    while (first || offset < checked.size())
    {
      const size_t header_size = first ? THP_INIT_HEADER_SIZE : THP_CONT_HEADER_SIZE;
      const size_t room = THP_PACKET_SIZE - header_size;
      const size_t count = std::min(room, checked.size() - offset);
      const size_t base = output.size();
      output.resize(base + THP_PACKET_SIZE, 0);
      uint8_t *packet = output.data() + base;

      if (first)
      {
        packet[0] = control;
        write_be16(packet + 1, channel_id);
        write_be16(packet + 3, declared_size);
      }
      else
      {
        packet[0] = CTRL_CONTINUATION;
        write_be16(packet + 1, channel_id);
      }
      std::memcpy(packet + header_size, checked.data() + offset, count);
      offset += count;
      first = false;
    }
    return output;
  }

  void FrameAssembler::reset()
  {
    m_active = false;
    m_control = 0;
    m_channel_id = 0;
    m_declared_size = 0;
    m_buffer.clear();
  }

  FrameAssembler::Result FrameAssembler::start_packet(const uint8_t *packet,
                                                       size_t packet_size, Frame &frame)
  {
    m_active = true;
    m_control = packet[0];
    m_channel_id = read_be16(packet + 1);
    m_declared_size = read_be16(packet + 3);
    m_buffer.clear();

    if (m_declared_size < THP_CRC_SIZE)
    {
      reset();
      return Result::DISCARDED;
    }

    m_buffer.reserve(m_declared_size);
    const size_t count = std::min(m_declared_size, packet_size - THP_INIT_HEADER_SIZE);
    append(m_buffer, packet + THP_INIT_HEADER_SIZE, count);
    return m_buffer.size() >= m_declared_size ? finish(frame) : Result::NEED_MORE;
  }

  FrameAssembler::Result FrameAssembler::finish(Frame &frame)
  {
    const size_t payload_size = m_declared_size - THP_CRC_SIZE;
    const uint32_t expected = read_be32(m_buffer.data() + payload_size);

    Bytes checked;
    checked.reserve(THP_INIT_HEADER_SIZE + payload_size);
    checked.push_back(m_control);
    checked.push_back(static_cast<uint8_t>(m_channel_id >> 8));
    checked.push_back(static_cast<uint8_t>(m_channel_id));
    checked.resize(THP_INIT_HEADER_SIZE);
    write_be16(checked.data() + 3, static_cast<uint16_t>(m_declared_size));
    checked.insert(checked.end(), m_buffer.begin(), m_buffer.begin() + payload_size);

    if (crc32(checked.data(), checked.size()) != expected)
    {
      reset();
      return Result::DISCARDED;
    }

    frame.control = m_control;
    frame.channel_id = m_channel_id;
    frame.payload.assign(m_buffer.begin(), m_buffer.begin() + payload_size);
    reset();
    return Result::COMPLETE;
  }

  FrameAssembler::Result FrameAssembler::feed(const void *packet_data,
                                               size_t packet_size, Frame &frame)
  {
    if (!packet_data || packet_size != THP_PACKET_SIZE)
      return Result::DISCARDED;
    const auto *packet = static_cast<const uint8_t *>(packet_data);

    if (!(packet[0] & CTRL_CONTINUATION))
      return start_packet(packet, packet_size, frame);

    if (!m_active || read_be16(packet + 1) != m_channel_id)
      return m_active ? Result::NEED_MORE : Result::DISCARDED;

    const size_t remaining = m_declared_size - m_buffer.size();
    const size_t count = std::min(remaining, packet_size - THP_CONT_HEADER_SIZE);
    append(m_buffer, packet + THP_CONT_HEADER_SIZE, count);
    return m_buffer.size() >= m_declared_size ? finish(frame) : Result::NEED_MORE;
  }

}}}
