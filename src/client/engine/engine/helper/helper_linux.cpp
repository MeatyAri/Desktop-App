#include "helper_linux.h"

#include "utils/dnsscripts_linux.h"

Helper_linux::Helper_linux(std::unique_ptr<IHelperBackend> backend, spdlog::logger *logger) : Helper_posix(std::move(backend), logger)
{
}

void Helper_linux::setDnsLeakProtectEnabled(bool bEnabled)
{
    // The enable path (with tunnel interface + DNS servers) is driven helper-side from
    // sendConnectStatus, which already carries that data for both protocols. This entry point is the
    // explicit teardown used by the disconnect cleanup; send the config payload the helper now expects.
    DnsLeakProtectConfig config;
    config.enabled = bEnabled;
    sendCommand(HelperCommand::setDnsLeakProtectEnabled, config);
}

void Helper_linux::setGaiIpv4PriorityEnabled(bool bEnabled)
{
    sendCommand(HelperCommand::setGaiIpv4PriorityEnabled, bEnabled);
}

void Helper_linux::setOpenVpnDcoMode(bool useDco)
{
    sendCommand(HelperCommand::setOpenVpnDcoMode, useDco);
}

QString Helper_linux::installerStageAndVerify(const QString &srcPath)
{
    auto result = sendCommand(HelperCommand::installerStageAndVerify, srcPath.toStdString());
    std::string stagedPath;
    bool success = false;
    deserializeAnswer(result, stagedPath, success);
    if (!success) {
        return QString();
    }
    return QString::fromStdString(stagedPath);
}

bool Helper_linux::startIkev2(const QString &serverIp, const QString &hostname, const QString &username, const QString &password,
                              const QString &dnsServer)
{
    Ikev2Config config;
    config.serverIp = serverIp.toStdString();
    config.hostname = hostname.toStdString();
    config.username = username.toStdString();
    config.password = password.toStdString();
    config.dnsServer = dnsServer.toStdString();

    CmdDnsManager dnsManager = kNetworkManager;
    switch (DnsScripts_linux::instance().dnsManager()) {
    case DnsScripts_linux::SCRIPT_TYPE::SYSTEMD_RESOLVED:
        dnsManager = kSystemdResolved;
        break;
    case DnsScripts_linux::SCRIPT_TYPE::RESOLV_CONF:
        dnsManager = kResolvConf;
        break;
    case DnsScripts_linux::SCRIPT_TYPE::NETWORK_MANAGER:
    default:
        break;
    }

    auto result = sendCommand(HelperCommand::startIkev2, config, dnsManager);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

Ikev2Status Helper_linux::getIkev2Status()
{
    auto result = sendCommand(HelperCommand::getIkev2Status);
    Ikev2Status status;
    deserializeAnswer(result, status);
    return status;
}

void Helper_linux::stopIkev2()
{
    sendCommand(HelperCommand::stopIkev2);
}
