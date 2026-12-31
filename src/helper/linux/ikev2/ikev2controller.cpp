#include "ikev2controller.h"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <functional>
#include <spdlog/spdlog.h>
#include <sstream>

#include "../../common/process_kill_posix.h"
#include "../../common/spawn_posix.h"
#include "../../common/validation_posix.h"
#include "../network_marks.h"
#include "../utils.h"
#include "utils/log/debug_trace.h"
#include "viciclient.h"

namespace
{

const std::string kCharonName = WS_PRODUCT_NAME_LOWER "strongswan";

const std::string kRunDir = WS_LINUX_RUN_DIR "/ikev2";
const std::string kConfigPath = kRunDir + "/strongswan.conf";
const std::string kPidPath = kRunDir + "/charon.pid";
const std::string kViciPath = kRunDir + "/charon.vici";
const std::string kDnsPath = kRunDir + "/dns";

const std::string kConnectionName = "ikev2";

constexpr auto kCharonStartTimeout = std::chrono::seconds(5);
constexpr auto kDnsTimeout = std::chrono::seconds(2);
constexpr int kStatusIntervalMs = 1000;

// The distributions' CA bundles, as used by e.g. Go's crypto/x509.
const std::vector<std::string> kCaBundlePaths = {
    "/etc/ssl/certs/ca-certificates.crt",                 // Debian, Ubuntu, Arch
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",  // Fedora
    "/etc/pki/tls/certs/ca-bundle.crt",                   // Older Fedora
    "/var/lib/ca-certificates/ca-bundle.pem",             // openSUSE
    "/etc/ssl/ca-bundle.pem",                             // Older openSUSE
};

bool writeConfig()
{
    // charon and its sockets are for root only, so keep everybody else out of the folder.
    std::error_code ec;
    std::filesystem::remove_all(kRunDir, ec);
    std::filesystem::create_directories(kRunDir, ec);
    if (ec) {
        spdlog::error("IKEv2: could not create {}: {}", kRunDir, ec.message());
        return false;
    }
    std::filesystem::permissions(kRunDir, std::filesystem::perms::owner_all, ec);
    if (ec) {
        spdlog::error("IKEv2: could not set the permissions of {}: {}", kRunDir, ec.message());
        return false;
    }

    // - Any free local ports, so another IPsec daemon on this machine is not in the way.
    // - The helper handles the tunnel address and routes. charon only adds the policy rule that sends
    //   packets without our mark to our table, and marks its own packets. It ignores the tunnel
    //   interface, which is never a way to reach the server.
    // - No logs of its own once running: the helper logs the messages it gets over VICI, without the
    //   username. Startup problems, which come before that, go to stderr and so to the journal.
    std::ofstream file(kConfigPath);
    file << "charon {\n"
            "  port = 0\n"
            "  port_nat_t = 0\n"
            "  install_routes = no\n"
            "  install_virtual_ip = no\n"
            "  interfaces_ignore = " << Ikev2Adapter::name() << "\n"
            "  routing_table = " << marks::kIkev2RoutingTable << "\n"
            "  routing_table_prio = " << marks::kIkev2RulePriority << "\n"
            "  retransmit_timeout = 2.0\n"
            "  retransmit_tries = 4\n"
            "  filelog {\n"
            "    stderr {\n"
            "      default = -1\n"
            "      dmn = 1\n"
            "      lib = 1\n"
            "      knl = 1\n"
            "    }\n"
            "  }\n"
            "  syslog {\n"
            "    daemon {\n"
            "      default = -1\n"
            "    }\n"
            "  }\n"
            "  plugins {\n"
            "    kernel-netlink {\n"
            "      fwmark = !" << marks::kIkev2FwMark << "\n"
            "    }\n"
            "    socket-default {\n"
            "      fwmark = " << marks::kIkev2FwMark << "\n"
            "      use_ipv6 = no\n"
            "    }\n"
            "    updown {\n"
            "      dns_handler = yes\n"
            "    }\n"
            "    vici {\n"
            "      socket = unix://" << kViciPath << "\n"
            "    }\n"
            "  }\n"
            "}\n";
    file.close();
    if (!file) {
        spdlog::error("IKEv2: could not write {}", kConfigPath);
        return false;
    }
    return true;
}

std::vector<std::string> systemCaCertificates()
{
    static const std::string kBegin = "-----BEGIN CERTIFICATE-----";
    static const std::string kEnd = "-----END CERTIFICATE-----";

    for (const auto &path : kCaBundlePaths) {
        std::ifstream file(path);
        if (!file) {
            continue;
        }
        std::stringstream content;
        content << file.rdbuf();
        const std::string pem = content.str();

        std::vector<std::string> certificates;
        size_t begin = 0;
        while ((begin = pem.find(kBegin, begin)) != std::string::npos) {
            const size_t end = pem.find(kEnd, begin);
            if (end == std::string::npos) {
                break;
            }
            certificates.push_back(pem.substr(begin, end + kEnd.size() - begin) + "\n");
            begin = end;
        }
        if (!certificates.empty()) {
            spdlog::debug("IKEv2: {} CA certificates in {}", certificates.size(), path);
            return certificates;
        }
    }
    return {};
}

Vici::Section connectionMessage(const Ikev2Config &config)
{
    const std::string mark = std::to_string(marks::kIkev2FwMark);
    const std::string interfaceId = std::to_string(marks::kIkev2InterfaceId);

    Vici::Section local;
    local.add("auth", "eap-mschapv2").add("id", config.username).add("eap_id", config.username);
    Vici::Section remote;
    remote.add("auth", "pubkey").add("id", config.hostname);

    // The plugin that hands out the DNS servers only passes them to this command. The values come from
    // parsed addresses, so they are safe in a shell.
    Vici::Section child;
    child.add("esp_proposals", std::vector<std::string>{"aes256gcm16-ecp384"})
        .add("remote_ts", std::vector<std::string>{"0.0.0.0/0"})
        .add("if_id_in", interfaceId)
        .add("if_id_out", interfaceId)
        .add("set_mark_out", mark)
        .add("rekey_time", "24h")
        .add("updown", "echo \"$PLUTO_DNS4_1 $PLUTO_DNS4_2\" > " + kDnsPath);
    Vici::Section children;
    children.add(kConnectionName, child);

    Vici::Section connection;
    connection.add("version", "2")
        .add("remote_addrs", std::vector<std::string>{config.serverIp})
        .add("remote_port", "500")
        .add("proposals", std::vector<std::string>{"aes256gcm16-prfsha384-prfsha256-ecp384"})
        .add("vips", std::vector<std::string>{"0.0.0.0"})
        // Plain ESP is often blocked, and UDP is what the other platforms end up with behind NAT.
        .add("encap", "yes")
        // MOBIKE sends the server all addresses of this machine, e.g. those of container networks. Without it,
        // a connection cannot move to another address; see the check of the local address in run().
        .add("mobike", "no")
        .add("dpd_delay", "30s")
        .add("rekey_time", "24h")
        .add("local", local)
        .add("remote", remote)
        .add("children", children);

    Vici::Section message;
    message.add(kConnectionName, connection);
    return message;
}

// Only charon's own children write the file, and only with addresses. An incomplete line has no newline yet.
bool readDnsServers(std::vector<std::string> &servers)
{
    std::ifstream file(kDnsPath);
    std::string line;
    if (!file || !std::getline(file, line) || file.eof()) {
        return false;
    }
    servers.clear();
    std::istringstream stream(line);
    std::string server;
    while (stream >> server) {
        if (Validation::isValidIpv4Address(server)) {
            servers.push_back(server);
        }
    }
    return true;
}

bool waitFor(std::chrono::milliseconds timeout, const std::function<bool()> &isAborted, const std::function<bool()> &isDone)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!isDone()) {
        if (isAborted() || std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return true;
}

bool startsWith(const std::string &text, const std::string &prefix)
{
    return text.compare(0, prefix.size(), prefix) == 0;
}

void replaceAll(std::string &text, const std::string &from, const std::string &to)
{
    for (size_t pos = 0; (pos = text.find(from, pos)) != std::string::npos; pos += to.size()) {
        text.replace(pos, from.size(), to);
    }
}

} // namespace

Ikev2Controller::~Ikev2Controller()
{
    isCancelled_ = true;
    if (thread_.joinable()) {
        thread_.join();
    }
}

bool Ikev2Controller::start(const Ikev2Config &config, const std::string &dnsScript)
{
    WS_DEBUG_TRACE_SCOPE("Ikev2Controller::start");
    stop();

    std::string charonPath;
    if (!writeConfig() || !Utils::locateHelperExecutable(kCharonName, charonPath)) {
        return false;
    }

    Spawn::Options opts;
    opts.cwd = WS_LINUX_INSTALL_DIR;
    opts.extraEnv = {{"STRONGSWAN_CONF", kConfigPath}, {"OPENSSL_CONF", "/dev/null"}};
    pid_t pid = 0;
    if (!Spawn::spawnDetached(charonPath, {"--pid-file", kPidPath}, opts, &pid)) {
        spdlog::error("IKEv2: could not start {}", charonPath);
        return false;
    }

    setState(kIkev2StateConnecting);
    isCancelled_ = false;
    thread_ = std::thread(&Ikev2Controller::run, this, config, dnsScript, pid);
    return true;
}

void Ikev2Controller::stop()
{
    WS_DEBUG_TRACE_SCOPE("Ikev2Controller::stop");
    isCancelled_ = true;
    if (thread_.joinable()) {
        thread_.join();
    }

    // On SIGTERM, charon tells the server that the connection is closed and removes its kernel state.
    ProcessKill::terminateAndWait(kCharonName);
    adapter_.down();

    std::error_code ec;
    std::filesystem::remove_all(kRunDir, ec);

    std::lock_guard<std::mutex> lock(mutex_);
    status_ = Ikev2Status();
}

Ikev2Status Ikev2Controller::status() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    Ikev2Status status = status_;
    if (status.state == kIkev2StateConnected) {
        Ikev2Adapter::statistics(status.bytesReceived, status.bytesTransmitted);
    }
    return status;
}

void Ikev2Controller::setState(Ikev2ServiceState state)
{
    std::lock_guard<std::mutex> lock(mutex_);
    status_.state = state;
}

void Ikev2Controller::run(Ikev2Config config, std::string dnsScript, pid_t charonPid)
{
    const auto isCancelled = [this] { return isCancelled_.load(); };
    bool isEapStarted = false;
    bool isAuthFailed = false;
    bool isTunnelUp = false;
    std::string ipAddress;  // of the tunnel
    std::string localHost;  // the address of this machine that the connection uses

    const auto onEvent = [&](const std::string &name, const Vici::Section &event) {
        if (name == "log") {
            std::string message = event.value("msg");
            // These two only list the system's CA certificates.
            if (startsWith(message, "loaded certificate") || startsWith(message, "sending cert request for")) {
                return;
            }
            // Before EAP, the server has not asked for the credentials yet and rejects something else.
            if (startsWith(message, "server requested EAP")) {
                isEapStarted = true;
            } else if (startsWith(message, "received EAP_FAILURE")
                       || (isEapStarted && startsWith(message, "received AUTHENTICATION_FAILED notify"))) {
                isAuthFailed = true;
            }
            replaceAll(message, config.username, "<username>");
            spdlog::debug("charon [{}] {}", event.value("group"), message);
        } else if (name == "list-sa") {
            const Vici::Section *ike = event.section(kConnectionName);
            const Vici::Section *children = ike ? ike->section("child-sas") : nullptr;
            const std::vector<std::string> addresses = ike ? ike->list("local-vips") : std::vector<std::string>();
            if (!children || addresses.empty()) {
                return;
            }
            // When this machine gets another address, e.g. on another Wi-Fi, no traffic passes anymore, but
            // charon keeps the connection and tries to replace it with one that can have another tunnel
            // address. Take the tunnel as down instead, so that the app reconnects.
            const std::string localAddress = ike->value("local-host");
            if (!ipAddress.empty() && (addresses.front() != ipAddress || localAddress != localHost)) {
                return;
            }
            for (const auto &[childName, child] : children->sections) {
                const std::string state = child.value("state");
                if (state == "INSTALLED" || state == "UPDATING" || state == "REKEYING" || state == "REKEYED") {
                    isTunnelUp = true;
                    ipAddress = addresses.front();
                    localHost = localAddress;
                }
            }
        }
    };

    const auto fail = [&](const std::string &what) {
        if (!isCancelled_) {
            spdlog::error("IKEv2: {}", what);
            setState(isAuthFailed ? kIkev2StateAuthFailed : kIkev2StateFailed);
        }
    };

    Vici::Client client(onEvent, isCancelled);
    const auto isCharonGone = [&] { return isCancelled_ || (charonPid > 0 && kill(charonPid, 0) != 0 && errno == ESRCH); };
    if (!waitFor(kCharonStartTimeout, isCharonGone, [&] { return client.connect(kViciPath); })) {
        return fail("charon did not start");
    }
    if (!client.registerEvent("log") || !client.registerEvent("list-sa")) {
        return fail("could not register for charon's events");
    }

    std::string error;
    size_t loadedCertificates = 0;
    for (const auto &certificate : systemCaCertificates()) {
        Vici::Section message;
        message.add("type", "X509").add("flag", "CA").add("data", certificate);
        // One that charon cannot use must not prevent the connection.
        if (client.requestSuccess("load-cert", message, error)) {
            ++loadedCertificates;
        }
    }
    if (loadedCertificates == 0) {
        return fail("no CA certificates to verify the server with");
    }

    Vici::Section secret;
    secret.add("type", "EAP").add("data", config.password).add("owners", std::vector<std::string>{config.username});
    if (!client.requestSuccess("load-shared", secret, error)) {
        return fail("could not load the credentials: " + error);
    }
    if (!client.requestSuccess("load-conn", connectionMessage(config), error)) {
        return fail("could not load the connection: " + error);
    }

    // Without a timeout of its own: charon gives up when its retransmits do, and the client stops us before that.
    Vici::Section initiate;
    initiate.add("child", kConnectionName).add("ike", kConnectionName);
    if (!client.requestSuccess("initiate", initiate, error)) {
        // The log events are queued separately, so the reason for the failure can arrive after the response.
        client.processEvents(200);
        return fail("could not connect: " + error);
    }

    Vici::Section response;
    if (!client.request("list-sas", Vici::Section(), response) || !isTunnelUp || !Validation::isValidIpv4Address(ipAddress)) {
        return fail("the server did not assign an address");
    }

    std::vector<std::string> dnsServers;
    waitFor(kDnsTimeout, isCancelled, [&] { return readDnsServers(dnsServers); });
    if (!config.dnsServer.empty()) {
        dnsServers = {config.dnsServer};
    }
    if (dnsServers.empty()) {
        return fail("the server did not assign a DNS server");
    }

    if (isCancelled_) {
        return;
    }
    if (!adapter_.up(ipAddress, dnsServers, dnsScript)) {
        return fail("could not set up the tunnel interface");
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        status_.state = kIkev2StateConnected;
        status_.adapterName = Ikev2Adapter::name();
        status_.ipAddress = ipAddress;
        status_.dnsServers = dnsServers;
    }
    spdlog::info("IKEv2: connected, address {}", ipAddress);

    // The tunnel is down once charon no longer lists it, twice in a row so that no moment in the middle
    // of a rekeying counts.
    int misses = 0;
    while (misses < 2) {
        if (!client.processEvents(kStatusIntervalMs)) {
            return fail("lost the connection to charon");
        }
        isTunnelUp = false;
        if (!client.request("list-sas", Vici::Section(), response)) {
            return fail("lost the connection to charon");
        }
        misses = isTunnelUp ? 0 : misses + 1;
    }
    fail("the tunnel went down");
}
