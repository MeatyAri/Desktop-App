#pragma once

#include <functional>
#include <string>

#include "vicimessage.h"

namespace Vici
{

// A blocking client for charon's VICI socket, for use from a single thread. Every wait ends early once
// isCancelled returns true.
class Client
{
public:
    using EventHandler = std::function<void(const std::string &name, const Section &event)>;

    Client(EventHandler onEvent, std::function<bool()> isCancelled);
    ~Client();
    Client(const Client &) = delete;
    Client &operator=(const Client &) = delete;

    bool connect(const std::string &socketPath);

    bool registerEvent(const std::string &name);

    // Sends a command and waits for its response, however long that takes. Events that arrive in the
    // meantime go to the event handler. Returns false if the connection failed or the wait was cancelled.
    bool request(const std::string &command, const Section &message, Section &response);

    // The same for commands that report "success" and "errmsg". Returns false on any failure.
    bool requestSuccess(const std::string &command, const Section &message, std::string &errorMessage);

    // Handles events for the given time. Returns false if the connection failed or the wait was cancelled.
    bool processEvents(int timeoutMs);

private:
    enum class ReadResult { kPacket, kTimeout, kFailed };

    bool sendPacket(const std::string &packet);
    // A negative timeout waits indefinitely.
    ReadResult readPacket(std::string &packet, int timeoutMs);
    // Returns the type of the first packet that is not an event, or -1.
    int readReply(std::string &payload);
    void handleEvent(const std::string &packet);

    EventHandler onEvent_;
    std::function<bool()> isCancelled_;
    int fd_ = -1;
    std::string buffer_;
};

} // namespace Vici
