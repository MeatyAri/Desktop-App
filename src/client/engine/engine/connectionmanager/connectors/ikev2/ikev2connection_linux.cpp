#include "ikev2connection_linux.h"

#include "utils/crashhandler.h"
#include "utils/log/categories.h"

IKEv2Connection_linux::IKEv2Connection_linux(QObject *parent, Helper *helper, types::Protocol protocol, const Ikev2SessionParams &sessionParams) :
    Ikev2ConnectionBase(parent, protocol, sessionParams), helper_(helper)
{
}

IKEv2Connection_linux::~IKEv2Connection_linux()
{
    stopThread();
}

void IKEv2Connection_linux::startConnect()
{
    stopThread();
    isStopRequested_ = false;
    stopSignal_.tryAcquire(stopSignal_.available());

    qCInfo(LOG_IKEV2) << "Connecting to" << descr_.hostname << "(" << descr_.ip << ")";
    setState(State::kConnecting);
    start(LowPriority);
}

void IKEv2Connection_linux::startDisconnect()
{
    if (isDisconnected()) {
        emit disconnected();
        return;
    }
    isStopRequested_ = true;
    stopSignal_.release();
}

bool IKEv2Connection_linux::isDisconnected() const
{
    QMutexLocker locker(&stateMutex_);
    return state_ == State::kDisconnected;
}

void IKEv2Connection_linux::run()
{
    BIND_CRASH_HANDLER_FOR_THREAD();

    if (!helper_->startIkev2(descr_.ip, descr_.hostname, username(), password(), env_.primaryDnsServer)) {
        qCCritical(LOG_IKEV2) << "The helper could not start IKEv2";
        finish(ConnectError::kVpnServiceSetupFailure);
        return;
    }

    bool isConnected = false;
    while (!isStopRequested_) {
        const Ikev2Status status = helper_->getIkev2Status();
        switch (status.state) {
        case kIkev2StateConnecting:
            break;
        case kIkev2StateConnected:
            if (!isConnected) {
                isConnected = true;
                qCInfo(LOG_IKEV2) << "Connected";

                // The tunnel is point-to-point and has no gateway, so its own address stands in for one,
                // as for WireGuard.
                AdapterGatewayInfo info;
                info.setAdapterName(QString::fromStdString(status.adapterName));
                info.addAdapterIp(types::IpAddress(status.ipAddress));
                info.addGatewayIp(types::IpAddress(status.ipAddress));
                for (const auto &dns : status.dnsServers) {
                    info.addDnsServer(types::IpAddress(dns));
                }
                setState(State::kConnected);
                emit connected(info);
            }
            emit statisticsUpdated(status.bytesReceived, status.bytesTransmitted, true);
            break;
        case kIkev2StateAuthFailed:
            qCWarning(LOG_IKEV2) << "The server rejected the credentials";
            finish(ConnectError::kAuthFailure);
            return;
        case kIkev2StateNone:
        case kIkev2StateFailed:
            qCWarning(LOG_IKEV2) << (isConnected ? "The tunnel went down" : "Could not connect") << ", see the helper log";
            finish(isConnected ? ConnectError::kNoError : ConnectError::kTransientTunnelFailure);
            return;
        }
        stopSignal_.tryAcquire(1, isConnected ? kConnectedPollMs : kConnectingPollMs);
    }
    finish(ConnectError::kNoError);
}

void IKEv2Connection_linux::setState(State state)
{
    QMutexLocker locker(&stateMutex_);
    state_ = state;
}

void IKEv2Connection_linux::stopThread()
{
    isStopRequested_ = true;
    stopSignal_.release();
    wait();
}

void IKEv2Connection_linux::finish(ConnectError err)
{
    helper_->stopIkev2();
    setState(State::kDisconnected);

    if (err != ConnectError::kNoError) {
        emit error(err);
    }
    // After any other error, ConnectionManager calls startDisconnect(), which emits it.
    if (err == ConnectError::kNoError || err == ConnectError::kAuthFailure) {
        emit disconnected();
    }
}
