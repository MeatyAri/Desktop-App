#pragma once

#include <QObject>
#include <QTest>

// Unit tests for IKEv2Connection_linux against a fake helper: which signals ConnectionManager gets for
// each outcome, and that the helper's tunnel is stopped every time.
class TestIkev2ConnectionLinux : public QObject
{
    Q_OBJECT

private slots:
    void testConnectAndDisconnect();
    void testDisconnectWhileConnecting();
    void testDisconnectWithoutConnect();
    void testWrongCredentials();
    void testConnectFailure();
    void testStartFailure();
    void testTunnelLost();
    void testHelperNotResponding();
    void testReconnect();
};
