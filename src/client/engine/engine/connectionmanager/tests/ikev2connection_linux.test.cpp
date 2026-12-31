#include <QMutex>
#include <QSignalSpy>
#include <QtTest>
#include <spdlog/spdlog.h>

#include "ikev2connection_linux.test.h"

#include "engine/connectionmanager/connectors/ikev2/ikev2connection_linux.h"

namespace {

class FakeHelperBackend : public IHelperBackend
{
public:
    void startInstallHelper(bool) override {}
    State currentState() const override { return State::kConnected; }
    bool reinstallHelper() override { return true; }

    std::string sendCmd(int cmdId, const std::string &data) override
    {
        QMutexLocker locker(&mutex_);
        switch (static_cast<HelperCommand>(cmdId)) {
        case HelperCommand::startIkev2: {
            std::istringstream stream(data, std::ios::binary);
            boost::archive::binary_iarchive archive(stream, boost::archive::no_header);
            archive >> config_;
            ++starts_;
            return serialize(isStartSuccessful_);
        }
        case HelperCommand::getIkev2Status:
            return isResponding_ ? serialize(status_) : std::string();
        case HelperCommand::stopIkev2:
            ++stops_;
            return std::string();
        default:
            return std::string();
        }
    }

    void setStatus(Ikev2ServiceState state)
    {
        QMutexLocker locker(&mutex_);
        status_ = Ikev2Status();
        status_.state = state;
        if (state == kIkev2StateConnected) {
            status_.adapterName = "utun421";
            status_.ipAddress = "10.120.0.1";
            status_.dnsServers = {"10.255.255.1"};
            status_.bytesReceived = 1000;
            status_.bytesTransmitted = 200;
        }
    }
    void setStartSuccessful(bool isSuccessful) { QMutexLocker locker(&mutex_); isStartSuccessful_ = isSuccessful; }
    void setResponding(bool isResponding) { QMutexLocker locker(&mutex_); isResponding_ = isResponding; }

    Ikev2Config config() const { QMutexLocker locker(&mutex_); return config_; }
    int starts() const { QMutexLocker locker(&mutex_); return starts_; }
    int stops() const { QMutexLocker locker(&mutex_); return stops_; }

private:
    template<class T>
    static std::string serialize(const T &value)
    {
        std::ostringstream stream(std::ios::binary);
        boost::archive::binary_oarchive archive(stream, boost::archive::no_header);
        archive << value;
        return stream.str();
    }

    mutable QMutex mutex_;
    Ikev2Status status_;
    Ikev2Config config_;
    bool isStartSuccessful_ = true;
    bool isResponding_ = true;
    int starts_ = 0;
    int stops_ = 0;
};

struct Fixture
{
    FakeHelperBackend *backend = new FakeHelperBackend;
    Helper helper{std::unique_ptr<IHelperBackend>(backend), spdlog::default_logger_raw()};
    IKEv2Connection_linux connection;
    QSignalSpy connectedSpy{&connection, &IConnection::connected};
    QSignalSpy disconnectedSpy{&connection, &IConnection::disconnected};
    QSignalSpy errorSpy{&connection, &IConnection::error};
    QSignalSpy statisticsSpy{&connection, &IConnection::statisticsUpdated};

    Fixture() : connection(nullptr, &helper, types::Protocol::IKEV2, sessionParams())
    {
        backend->setStatus(kIkev2StateConnecting);

        CurrentConnectionDescr descr;
        descr.connectionNodeType = CONNECTION_NODE_DEFAULT;
        descr.protocol = types::Protocol::IKEV2;
        descr.ip = "198.51.100.1";
        descr.hostname = "vpn.example.com";
        AttemptEnvironment env;
        env.primaryDnsServer = "127.0.0.1";
        connection.prepare(descr, env);
    }

    static Ikev2SessionParams sessionParams()
    {
        Ikev2SessionParams params;
        params.serverCredentials = api_responses::ServerCredentials("user", "pass");
        return params;
    }

    ConnectError error() const { return errorSpy.at(0).at(0).value<ConnectError>(); }
};

} // namespace

void TestIkev2ConnectionLinux::testConnectAndDisconnect()
{
    Fixture f;
    f.connection.startConnect();
    QVERIFY(!f.connection.isDisconnected());
    f.backend->setStatus(kIkev2StateConnected);
    QTRY_COMPARE(f.connectedSpy.count(), 1);

    const Ikev2Config config = f.backend->config();
    QCOMPARE(config.serverIp, std::string("198.51.100.1"));
    QCOMPARE(config.hostname, std::string("vpn.example.com"));
    QCOMPARE(config.username, std::string("user"));
    QCOMPARE(config.password, std::string("pass"));
    QCOMPARE(config.dnsServer, std::string("127.0.0.1"));

    const auto info = f.connectedSpy.at(0).at(0).value<AdapterGatewayInfo>();
    QCOMPARE(info.adapterName(), QString("utun421"));
    QCOMPARE(info.adapterIpV4().toString(), std::string("10.120.0.1"));
    QCOMPARE(info.gatewayV4().toString(), std::string("10.120.0.1"));
    QCOMPARE(info.dnsServersAsStringList(), QStringList("10.255.255.1"));

    QTRY_VERIFY(f.statisticsSpy.count() >= 2);
    QCOMPARE(f.statisticsSpy.at(0).at(0).toULongLong(), 1000ull);
    QCOMPARE(f.statisticsSpy.at(0).at(1).toULongLong(), 200ull);
    QCOMPARE(f.statisticsSpy.at(0).at(2).toBool(), true);
    QCOMPARE(f.connectedSpy.count(), 1);

    f.connection.startDisconnect();
    QTRY_COMPARE(f.disconnectedSpy.count(), 1);
    QVERIFY(f.connection.isDisconnected());
    QCOMPARE(f.backend->stops(), 1);
    QCOMPARE(f.errorSpy.count(), 0);
}

void TestIkev2ConnectionLinux::testDisconnectWhileConnecting()
{
    Fixture f;
    f.connection.startConnect();
    f.connection.startDisconnect();
    QTRY_COMPARE(f.disconnectedSpy.count(), 1);
    QCOMPARE(f.backend->stops(), 1);
    QCOMPARE(f.connectedSpy.count(), 0);
    QCOMPARE(f.errorSpy.count(), 0);
}

void TestIkev2ConnectionLinux::testDisconnectWithoutConnect()
{
    Fixture f;
    f.connection.startDisconnect();
    QCOMPARE(f.disconnectedSpy.count(), 1);
    QCOMPARE(f.backend->stops(), 0);
}

void TestIkev2ConnectionLinux::testWrongCredentials()
{
    // ConnectionManager waits for disconnected() on its own after this error.
    Fixture f;
    f.backend->setStatus(kIkev2StateAuthFailed);
    f.connection.startConnect();
    QTRY_COMPARE(f.disconnectedSpy.count(), 1);
    QCOMPARE(f.errorSpy.count(), 1);
    QCOMPARE(f.error(), ConnectError::kAuthFailure);
    QCOMPARE(f.backend->stops(), 1);
}

void TestIkev2ConnectionLinux::testConnectFailure()
{
    // ConnectionManager answers any other error with startDisconnect().
    Fixture f;
    f.backend->setStatus(kIkev2StateFailed);
    f.connection.startConnect();
    QTRY_COMPARE(f.errorSpy.count(), 1);
    QCOMPARE(f.error(), ConnectError::kTransientTunnelFailure);
    QCOMPARE(f.disconnectedSpy.count(), 0);
    QCOMPARE(f.backend->stops(), 1);

    f.connection.startDisconnect();
    QCOMPARE(f.disconnectedSpy.count(), 1);
    QCOMPARE(f.backend->stops(), 1);
}

void TestIkev2ConnectionLinux::testStartFailure()
{
    Fixture f;
    f.backend->setStartSuccessful(false);
    f.connection.startConnect();
    QTRY_COMPARE(f.errorSpy.count(), 1);
    QCOMPARE(f.error(), ConnectError::kVpnServiceSetupFailure);
    QVERIFY(f.connection.isDisconnected());
}

void TestIkev2ConnectionLinux::testTunnelLost()
{
    Fixture f;
    f.backend->setStatus(kIkev2StateConnected);
    f.connection.startConnect();
    QTRY_COMPARE(f.connectedSpy.count(), 1);
    f.backend->setStatus(kIkev2StateFailed);
    QTRY_COMPARE(f.disconnectedSpy.count(), 1);
    QCOMPARE(f.errorSpy.count(), 0);
    QCOMPARE(f.backend->stops(), 1);
}

void TestIkev2ConnectionLinux::testHelperNotResponding()
{
    Fixture f;
    f.backend->setResponding(false);
    f.connection.startConnect();
    QTRY_COMPARE(f.errorSpy.count(), 1);
    QCOMPARE(f.error(), ConnectError::kTransientTunnelFailure);
}

void TestIkev2ConnectionLinux::testReconnect()
{
    Fixture f;
    f.backend->setStatus(kIkev2StateConnected);
    f.connection.startConnect();
    QTRY_COMPARE(f.connectedSpy.count(), 1);
    f.connection.startDisconnect();
    QTRY_COMPARE(f.disconnectedSpy.count(), 1);
    f.connection.startConnect();
    QTRY_COMPARE(f.connectedSpy.count(), 2);
    QCOMPARE(f.backend->starts(), 2);
}

QTEST_MAIN(TestIkev2ConnectionLinux)
