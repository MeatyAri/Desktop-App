#pragma once

#include <string>
#include <vector>

// The tunnel's network interface: an XFRM interface, so the tunnel has a device that routes, firewall
// rules and split tunneling can refer to, as they do for the other protocols.
class Ikev2Adapter
{
public:
    ~Ikev2Adapter();

    bool up(const std::string &ipAddress, const std::vector<std::string> &dnsServers, const std::string &dnsScript);
    void down();

    static std::string name();
    static void statistics(unsigned long long &bytesReceived, unsigned long long &bytesTransmitted);

private:
    bool setDnsServers(const std::vector<std::string> &dnsServers, const std::string &dnsScript);
    bool addFirewallRules(const std::string &ipAddress);

    std::string dnsScript_;
    std::vector<std::string> dnsScriptEnv_;
};
