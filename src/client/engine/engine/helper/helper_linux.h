#pragma once

#include "helper_posix.h"

// Linux commands
class Helper_linux : public Helper_posix
{
public:
    // Take ownership of the backend
    explicit Helper_linux(std::unique_ptr<IHelperBackend> backend, spdlog::logger *logger);

    void setDnsLeakProtectEnabled(bool bEnabled);
    void setGaiIpv4PriorityEnabled(bool bEnabled);
    void setOpenVpnDcoMode(bool useDco);

    QString installerStageAndVerify(const QString &srcPath);

    // dnsServer replaces the server's DNS servers if not empty.
    bool startIkev2(const QString &serverIp, const QString &hostname, const QString &username, const QString &password,
                    const QString &dnsServer);
    Ikev2Status getIkev2Status();
    void stopIkev2();
};
