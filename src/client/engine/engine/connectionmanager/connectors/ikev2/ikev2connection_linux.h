#pragma once

#include <atomic>
#include <QMutex>
#include <QSemaphore>

#include "engine/connectionmanager/connectors/ikev2/ikev2connectionbase.h"
#include "engine/helper/helper.h"

// The helper runs the tunnel with its bundled strongSwan; this class starts it and follows its status.
class IKEv2Connection_linux : public Ikev2ConnectionBase
{
    Q_OBJECT
public:
    explicit IKEv2Connection_linux(QObject *parent, Helper *helper, types::Protocol protocol, const Ikev2SessionParams &sessionParams);
    ~IKEv2Connection_linux() override;

    void startConnect() override;
    void startDisconnect() override;
    bool isDisconnected() const override;

protected:
    void run() override;

private:
    enum class State { kDisconnected, kConnecting, kConnected };
    static constexpr int kConnectingPollMs = 100;
    static constexpr int kConnectedPollMs = 500;

    void setState(State state);
    void stopThread();
    // Stops the tunnel and reports the end of the connection: the error, if there is one, and
    // disconnected() where ConnectionManager expects it.
    void finish(ConnectError err);

    Helper *helper_;
    State state_ = State::kDisconnected;
    mutable QMutex stateMutex_;
    std::atomic<bool> isStopRequested_ = false;
    QSemaphore stopSignal_;
};
