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

#include "credentials.hpp"
#include "../exceptions.hpp"
#include "scope_guard.h"

#include <boost/filesystem.hpp>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <io.h>
#include <share.h>
#include <sys/stat.h>
#else
#include <unistd.h>
#endif

namespace hw { namespace trezor { namespace thp {
namespace {

  constexpr size_t MAX_STORE_SIZE = 1024 * 1024;
  constexpr size_t MAX_CREDENTIAL_SIZE = 4096;
  constexpr size_t MAX_CREDENTIALS = 64;
  constexpr uint8_t STORE_MAGIC[8] = {'X', 'M', 'R', 'T', 'H', 'P', '1', 0};

  void put_u32(Bytes &out, uint32_t value)
  {
    for (size_t i = 0; i < 4; ++i)
      out.push_back(static_cast<uint8_t>(value >> (8 * i)));
  }

  uint32_t get_u32(const Bytes &input, size_t &offset)
  {
    if (input.size() - offset < 4)
      throw exc::SecurityException("THP credential store is truncated");
    uint32_t result = 0;
    for (size_t i = 0; i < 4; ++i)
      result |= uint32_t(input[offset++]) << (8 * i);
    return result;
  }

  template<size_t N>
  void get_array(const Bytes &input, size_t &offset, std::array<uint8_t, N> &out)
  {
    if (input.size() - offset < N)
      throw exc::SecurityException("THP credential store is truncated");
    std::copy_n(input.begin() + offset, N, out.begin());
    offset += N;
  }

  void append_key(Bytes &out, const Key32 &key)
  {
    out.insert(out.end(), key.begin(), key.end());
  }

  std::string temporary_store_path(const std::string &path)
  {
    Key32 random = random_key();
    std::ostringstream suffix;
    for (size_t i = 0; i < 8; ++i)
      suffix << std::hex << std::setw(2) << std::setfill('0') << unsigned(random[i]);
    wipe(random);
    return path + "." + suffix.str() + ".tmp";
  }

  void write_private_file(const std::string &path, const Bytes &data)
  {
#ifdef _WIN32
    int descriptor = -1;
    if (_sopen_s(&descriptor, path.c_str(), _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY,
                 _SH_DENYRW, _S_IREAD | _S_IWRITE) != 0)
      descriptor = -1;
#else
    const int descriptor = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
#endif
    if (descriptor < 0)
      throw exc::CommunicationException("THP: cannot create credential store: " + std::string(std::strerror(errno)));

    bool descriptor_open = true;
    try
    {
      size_t offset = 0;
      while (offset < data.size())
      {
#ifdef _WIN32
        const int written = _write(descriptor, data.data() + offset,
                                   static_cast<unsigned int>(data.size() - offset));
#else
        const ssize_t written = write(descriptor, data.data() + offset, data.size() - offset);
#endif
        if (written <= 0)
          throw exc::CommunicationException("THP: cannot write credential store");
        offset += static_cast<size_t>(written);
      }
#ifdef _WIN32
      if (_commit(descriptor) != 0)
#else
      if (fsync(descriptor) != 0)
#endif
        throw exc::CommunicationException("THP: cannot flush credential store");
#ifdef _WIN32
      const int close_result = _close(descriptor);
#else
      const int close_result = close(descriptor);
#endif
      descriptor_open = false;
      if (close_result != 0)
        throw exc::CommunicationException("THP: cannot close credential store");
    }
    catch (...)
    {
      if (descriptor_open)
      {
#ifdef _WIN32
        _close(descriptor);
#else
        close(descriptor);
#endif
      }
      throw;
    }
  }

  void validate_credential(const Credential &credential)
  {
    static const Key32 zero{};
    if (credential.trezor_public_key == zero || credential.host_private_key == zero ||
        credential.host_public_key == zero || credential.credential.empty() ||
        credential.credential.size() > MAX_CREDENTIAL_SIZE)
      throw exc::SecurityException("THP credential store contains an invalid credential");
    if (x25519_base(credential.host_private_key) != credential.host_public_key)
      throw exc::SecurityException("THP credential store contains a mismatched host key pair");
  }

  void wipe_credential(Credential &credential) noexcept
  {
    wipe(credential.trezor_public_key);
    wipe(credential.host_private_key);
    wipe(credential.host_public_key);
    wipe(credential.credential);
  }

} // namespace

  CredentialStore::~CredentialStore()
  {
    clear();
  }

  void CredentialStore::load(const std::string &path)
  {
    clear();
    if (path.empty())
      return;

    if (!boost::filesystem::exists(path))
      return;
    boost::system::error_code ec;
    const uintmax_t size = boost::filesystem::file_size(path, ec);
    if (ec)
      throw exc::CommunicationException("THP: cannot stat credential store: " + ec.message());
    if (size > MAX_STORE_SIZE)
      throw exc::SecurityException("THP credential store is too large");

    Bytes input(static_cast<size_t>(size));
    const epee::scope_guard input_cleaner([&input]() { wipe(input); });
    std::ifstream stream(path, std::ios::binary);
    if (!stream || (size && !stream.read(reinterpret_cast<char *>(input.data()), input.size())))
      throw exc::CommunicationException("THP: cannot read credential store");
    if (!stream || stream.peek() != std::ifstream::traits_type::eof())
      throw exc::CommunicationException("THP: cannot read complete credential store");

    try
    {
      size_t offset = 0;
      if (input.size() < sizeof(STORE_MAGIC) + 4 ||
          !equal_constant_time(input.data(), STORE_MAGIC, sizeof(STORE_MAGIC)))
        throw exc::SecurityException("THP credential store has an invalid header");
      offset += sizeof(STORE_MAGIC);
      const uint32_t count = get_u32(input, offset);
      if (count > MAX_CREDENTIALS)
        throw exc::SecurityException("THP credential store contains too many entries");

      std::vector<Credential> loaded;
      const epee::scope_guard loaded_cleaner([&loaded]() {
        for (Credential &credential : loaded)
          wipe_credential(credential);
      });
      loaded.reserve(count);
      for (uint32_t i = 0; i < count; ++i)
      {
        Credential credential;
        const epee::scope_guard credential_cleaner([&credential]() { wipe_credential(credential); });
        get_array(input, offset, credential.trezor_public_key);
        get_array(input, offset, credential.host_private_key);
        get_array(input, offset, credential.host_public_key);
        const uint32_t credential_size = get_u32(input, offset);
        if (credential_size > MAX_CREDENTIAL_SIZE || input.size() - offset < credential_size)
          throw exc::SecurityException("THP credential store contains an invalid entry size");
        credential.credential.assign(input.begin() + offset, input.begin() + offset + credential_size);
        offset += credential_size;
        validate_credential(credential);
        loaded.push_back(std::move(credential));
      }
      if (offset != input.size())
        throw exc::SecurityException("THP credential store has trailing data");
      m_entries = std::move(loaded);
    }
    catch (...)
    {
      clear();
      throw;
    }
  }

  void CredentialStore::save(const std::string &path) const
  {
    if (path.empty())
      return;
    if (m_entries.size() > MAX_CREDENTIALS)
      throw exc::SecurityException("THP credential store contains too many entries");

    Bytes output;
    const epee::scope_guard output_cleaner([&output]() { wipe(output); });
    output.insert(output.end(), STORE_MAGIC, STORE_MAGIC + sizeof(STORE_MAGIC));
    put_u32(output, static_cast<uint32_t>(m_entries.size()));
    for (const Credential &credential : m_entries)
    {
      validate_credential(credential);
      append_key(output, credential.trezor_public_key);
      append_key(output, credential.host_private_key);
      append_key(output, credential.host_public_key);
      put_u32(output, static_cast<uint32_t>(credential.credential.size()));
      output.insert(output.end(), credential.credential.begin(), credential.credential.end());
    }

    const boost::filesystem::path destination(path);
    const boost::filesystem::path parent = destination.parent_path();
    boost::system::error_code ec;
    if (!parent.empty())
      boost::filesystem::create_directories(parent, ec);
    if (ec)
      throw exc::CommunicationException("THP: cannot create credential store directory: " + ec.message());

    const std::string temporary = temporary_store_path(path);
    try
    {
      write_private_file(temporary, output);
#ifdef _WIN32
      if (!MoveFileExA(temporary.c_str(), path.c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        throw exc::CommunicationException("THP: cannot replace credential store: " +
                                          std::to_string(GetLastError()));
#else
      // POSIX rename atomically replaces the previous valid store. Never
      // delete that store merely because replacement failed.
      if (std::rename(temporary.c_str(), path.c_str()) != 0)
        throw exc::CommunicationException("THP: cannot replace credential store: " +
                                          std::string(std::strerror(errno)));
#endif
    }
    catch (...)
    {
      boost::filesystem::remove(temporary, ec);
      throw;
    }
  }

  const Credential *CredentialStore::find_matching(
      const Key32 &trezor_ephemeral_public_key,
      const Key32 &trezor_masked_static_public_key) const
  {
    for (const Credential &credential : m_entries)
    {
      Bytes mask_input;
      mask_input.reserve(64);
      mask_input.insert(mask_input.end(), credential.trezor_public_key.begin(), credential.trezor_public_key.end());
      mask_input.insert(mask_input.end(), trezor_ephemeral_public_key.begin(), trezor_ephemeral_public_key.end());
      Key32 mask = sha256(mask_input);
      wipe(mask_input);
      const epee::scope_guard mask_cleaner([&mask]() { wipe(mask); });
      try
      {
        const Key32 masked = x25519(mask, credential.trezor_public_key);
        if (equal_constant_time(masked.data(), trezor_masked_static_public_key.data(), masked.size()))
          return &credential;
      }
      catch (const exc::SecurityException &)
      {
        // Ignore a malformed/low-order entry without disabling other credentials.
      }
    }
    return nullptr;
  }

  void CredentialStore::upsert(const Credential &credential)
  {
    validate_credential(credential);
    for (auto it = m_entries.begin(); it != m_entries.end(); ++it)
    {
      if (it->trezor_public_key == credential.trezor_public_key)
      {
        wipe_credential(*it);
        *it = credential;
        return;
      }
    }
    if (m_entries.size() >= MAX_CREDENTIALS)
      throw exc::SecurityException("THP credential store is full");
    m_entries.push_back(credential);
  }

  bool CredentialStore::remove(const Key32 &trezor_public_key)
  {
    for (auto it = m_entries.begin(); it != m_entries.end(); ++it)
    {
      if (it->trezor_public_key == trezor_public_key)
      {
        wipe_credential(*it);
        m_entries.erase(it);
        return true;
      }
    }
    return false;
  }

  void CredentialStore::clear()
  {
    for (Credential &credential : m_entries)
      wipe_credential(credential);
    m_entries.clear();
  }

}}}
