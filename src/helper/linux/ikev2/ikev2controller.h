#pragma once

#include <atomic>
#include <mutex>
#include <string>
#include <sys/types.h>
#include <thread>
#include <vector>

#include "../../common/helper_commands.h"
#include "ikev2adapter.h"

// Runs the IKEv2 tunnel: starts the bundled strongSwan daemon (charon), configures it over its VICI
// socket and sets up the tunnel interface once the connection is established.
class Ikev2Controller
{
public:
    static Ikev2Controller &instance()
    {
        static Ikev2Controller controller;
        return controller;
    }

    // Returns once charon has been started. Connecting goes on in the background; see status().
    bool start(const Ikev2Config &config, const std::string &dnsScript);
    void stop();
    Ikev2Status status() const;

private:
    Ikev2Controller() = default;
    ~Ikev2Controller();

    void run(Ikev2Config config, std::string dnsScript, pid_t charonPid);
    void setState(Ikev2ServiceState state);

    std::thread thread_;
    std::atomic<bool> isCancelled_ = false;
    Ikev2Adapter adapter_;

    mutable std::mutex mutex_;
    Ikev2Status status_;
};
