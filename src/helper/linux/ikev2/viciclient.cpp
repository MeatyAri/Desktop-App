#include "viciclient.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <poll.h>
#include <spdlog/spdlog.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace Vici
{

namespace
{

enum PacketType : uint8_t {
    kCmdRequest = 0,
    kCmdResponse = 1,
    kCmdUnknown = 2,
    kEventRegister = 3,
    kEventUnregister = 4,
    kEventConfirm = 5,
    kEventUnknown = 6,
    kEvent = 7,
};

constexpr size_t kHeaderSize = 4;
constexpr size_t kMaxPacketSize = 512 * 1024;  // The limit charon itself applies.
constexpr int kCancelCheckMs = 100;

std::string namedPacket(PacketType type, const std::string &name)
{
    std::string packet;
    packet.push_back(static_cast<char>(type));
    packet.push_back(static_cast<char>(name.size()));
    return packet + name;
}

} // namespace

Client::Client(EventHandler onEvent, std::function<bool()> isCancelled)
    : onEvent_(std::move(onEvent)), isCancelled_(std::move(isCancelled))
{
}

Client::~Client()
{
    if (fd_ >= 0) {
        close(fd_);
    }
}

bool Client::connect(const std::string &socketPath)
{
    sockaddr_un addr = {};
    addr.sun_family = AF_UNIX;
    if (socketPath.size() >= sizeof(addr.sun_path)) {
        return false;
    }
    std::memcpy(addr.sun_path, socketPath.c_str(), socketPath.size());

    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return false;
    }
    if (::connect(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return false;
    }
    fd_ = fd;
    return true;
}

bool Client::registerEvent(const std::string &name)
{
    std::string payload;
    return sendPacket(namedPacket(kEventRegister, name)) && readReply(payload) == kEventConfirm;
}

bool Client::request(const std::string &command, const Section &message, Section &response)
{
    std::string packet = namedPacket(kCmdRequest, command);
    if (!encode(message, packet)) {
        spdlog::error("VICI: could not encode the {} request", command);
        return false;
    }
    std::string payload;
    if (!sendPacket(packet)) {
        return false;
    }
    const int type = readReply(payload);
    if (type == kCmdUnknown) {
        spdlog::error("VICI: charon does not know the command {}", command);
    }
    return type == kCmdResponse && decode(payload, response);
}

bool Client::requestSuccess(const std::string &command, const Section &message, std::string &errorMessage)
{
    Section response;
    if (!request(command, message, response)) {
        errorMessage = "no response";
        return false;
    }
    errorMessage = response.value("errmsg");
    return response.value("success") == "yes";
}

bool Client::processEvents(int timeoutMs)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (true) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        std::string packet;
        switch (readPacket(packet, std::max(0, static_cast<int>(left.count())))) {
        case ReadResult::kPacket:
            handleEvent(packet);
            break;
        case ReadResult::kTimeout:
            return true;
        case ReadResult::kFailed:
            return false;
        }
    }
}

bool Client::sendPacket(const std::string &packet)
{
    const uint32_t size = static_cast<uint32_t>(packet.size());
    std::string data;
    for (int shift = 24; shift >= 0; shift -= 8) {
        data.push_back(static_cast<char>((size >> shift) & 0xFF));
    }
    data += packet;

    size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t n = send(fd_, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            spdlog::error("VICI: send failed: {}", std::strerror(errno));
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

Client::ReadResult Client::readPacket(std::string &packet, int timeoutMs)
{
    const auto start = std::chrono::steady_clock::now();
    while (true) {
        if (buffer_.size() >= kHeaderSize) {
            size_t size = 0;
            for (size_t i = 0; i < kHeaderSize; ++i) {
                size = (size << 8) | static_cast<uint8_t>(buffer_[i]);
            }
            if (size == 0 || size > kMaxPacketSize) {
                spdlog::error("VICI: invalid packet size {}", size);
                return ReadResult::kFailed;
            }
            if (buffer_.size() >= kHeaderSize + size) {
                packet = buffer_.substr(kHeaderSize, size);
                buffer_.erase(0, kHeaderSize + size);
                return ReadResult::kPacket;
            }
        }

        if (isCancelled_()) {
            return ReadResult::kFailed;
        }
        int waitMs = kCancelCheckMs;
        if (timeoutMs >= 0) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
            const int left = timeoutMs - static_cast<int>(elapsed.count());
            if (left <= 0) {
                return ReadResult::kTimeout;
            }
            waitMs = std::min(waitMs, left);
        }

        pollfd pfd = {fd_, POLLIN, 0};
        const int ready = poll(&pfd, 1, waitMs);
        if (ready == 0 || (ready < 0 && errno == EINTR)) {
            continue;
        }
        if (ready < 0) {
            spdlog::error("VICI: poll failed: {}", std::strerror(errno));
            return ReadResult::kFailed;
        }
        char chunk[4096];
        const ssize_t n = recv(fd_, chunk, sizeof(chunk), 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            spdlog::error("VICI: charon closed the connection");
            return ReadResult::kFailed;
        }
        buffer_.append(chunk, static_cast<size_t>(n));
    }
}

int Client::readReply(std::string &payload)
{
    std::string packet;
    while (readPacket(packet, -1) == ReadResult::kPacket) {
        const uint8_t type = static_cast<uint8_t>(packet[0]);
        if (type != kEvent) {
            payload = packet.substr(1);
            return type;
        }
        handleEvent(packet);
    }
    return -1;
}

void Client::handleEvent(const std::string &packet)
{
    if (packet.size() < 2 || static_cast<uint8_t>(packet[0]) != kEvent) {
        return;
    }
    const size_t nameSize = static_cast<uint8_t>(packet[1]);
    if (packet.size() < 2 + nameSize) {
        return;
    }
    Section event;
    if (decode(packet.substr(2 + nameSize), event)) {
        onEvent_(packet.substr(2, nameSize), event);
    }
}

} // namespace Vici
