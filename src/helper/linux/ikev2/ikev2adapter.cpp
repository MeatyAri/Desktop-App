#include "ikev2adapter.h"

#include <fstream>
#include <net/if.h>
#include <spdlog/spdlog.h>

#include "../network_marks.h"
#include "../nftables/nftablescontroller.h"
#include "../tunnel_interface_names.h"
#include "../utils.h"

namespace
{

// Leaves room for the outer IP and UDP headers and the ESP overhead (at most 80 bytes together) on links
// down to an MTU of 1480, e.g. PPPoE.
constexpr int kMtu = 1400;

const std::string kTable = std::to_string(marks::kIkev2RoutingTable);

// Runs ahead of charon's own rule, which sends everything without our mark to our table: more specific
// routes in the main table, e.g. to the LAN, still win over the tunnel.
const std::vector<std::string> kMainTableRule = {"priority", std::to_string(marks::kIkev2RulePriority - 1), "table", "main",
                                                 "suppress_prefixlength", "0"};

bool run(const std::string &program, const std::vector<std::string> &args)
{
    std::string output;
    const int status = Utils::executeCommand(program, args, &output);
    if (status != 0) {
        spdlog::error("IKEv2: \"{} {}\" failed (exit status {}): {}", program, args.empty() ? "" : args[0], status, output);
        return false;
    }
    return true;
}

void deleteRules(const char *family, const std::vector<std::string> &rule)
{
    std::vector<std::string> args = {family, "rule", "del"};
    args.insert(args.end(), rule.begin(), rule.end());
    // An unclean exit can leave more than one behind.
    for (int i = 0; i < 10 && Utils::executeCommand("ip", args) == 0; ++i) {
    }
}

unsigned long long readCounter(const std::string &counter)
{
    std::ifstream file("/sys/class/net/" + Ikev2Adapter::name() + "/statistics/" + counter);
    unsigned long long value = 0;
    file >> value;
    return value;
}

} // namespace

Ikev2Adapter::~Ikev2Adapter()
{
    down();
}

std::string Ikev2Adapter::name()
{
    return TunnelInterfaceNames::kIkev2;
}

void Ikev2Adapter::statistics(unsigned long long &bytesReceived, unsigned long long &bytesTransmitted)
{
    bytesReceived = readCounter("rx_bytes");
    bytesTransmitted = readCounter("tx_bytes");
}

bool Ikev2Adapter::up(const std::string &ipAddress, const std::vector<std::string> &dnsServers, const std::string &dnsScript)
{
    std::vector<std::string> addMainTableRule = {"-4", "rule", "add"};
    addMainTableRule.insert(addMainTableRule.end(), kMainTableRule.begin(), kMainTableRule.end());

    // The default route comes last. It is what moves traffic into the tunnel, so all else must be ready.
    return run("ip", {"link", "add", name(), "type", "xfrm", "dev", "lo", "if_id", std::to_string(marks::kIkev2InterfaceId)})
        && run("ip", {"-4", "address", "add", ipAddress + "/32", "dev", name()})
        && run("ip", {"link", "set", "dev", name(), "mtu", std::to_string(kMtu), "up"})
        && setDnsServers(dnsServers, dnsScript)
        && addFirewallRules(ipAddress)
        && run("ip", addMainTableRule)
        && run("ip", {"-4", "route", "add", "default", "dev", name(), "table", kTable});
}

void Ikev2Adapter::down()
{
    if (!dnsScriptEnv_.empty()) {
        std::vector<std::string> args = {"script_type=down"};
        args.insert(args.end(), dnsScriptEnv_.begin(), dnsScriptEnv_.end());
        args.push_back(dnsScript_);
        run("env", args);
        dnsScriptEnv_.clear();
    }

    // Also removes the interface's address and routes.
    if (if_nametoindex(name().c_str()) != 0) {
        run("ip", {"link", "del", name()});
    }

    // charon removes its rule on a clean exit; this covers the other cases.
    const std::vector<std::string> charonRule = {"priority", std::to_string(marks::kIkev2RulePriority), "table", kTable};
    deleteRules("-4", kMainTableRule);
    deleteRules("-4", charonRule);
    deleteRules("-6", charonRule);

    std::string buf = nft::addTable();
    for (const char *chain : {"ike_raw_pre", "ike_mangle_post", "ike_mangle_pre"}) {
        buf += nft::deleteChain(chain);
    }
    NftablesController::instance().run(buf);
}

bool Ikev2Adapter::setDnsServers(const std::vector<std::string> &dnsServers, const std::string &dnsScript)
{
    dnsScript_ = dnsScript;
    // is_wireguard only makes update-resolv-conf treat these servers as the exclusive ones, which holds
    // for any full tunnel. DOMAIN-ROUTE does the same for systemd-resolved.
    dnsScriptEnv_ = {"is_wireguard=1", "dev=" + name(), "foreign_option_0=dhcp-option DOMAIN-ROUTE ."};
    for (size_t i = 0; i < dnsServers.size(); ++i) {
        dnsScriptEnv_.push_back("foreign_option_" + std::to_string(i + 1) + "=dhcp-option DNS " + dnsServers[i]);
    }
    std::vector<std::string> args = {"script_type=up"};
    args.insert(args.end(), dnsScriptEnv_.begin(), dnsScriptEnv_.end());
    args.push_back(dnsScript_);
    return run("env", args);
}

bool Ikev2Adapter::addFirewallRules(const std::string &ipAddress)
{
    // Lets the reverse path filter see the mark restored below. Without it, strict filtering looks up the
    // server's address in our table, gets the tunnel, and drops the server's packets.
    Utils::executeCommand("sysctl", {"-q", "net.ipv4.conf.all.src_valid_mark=1"});

    const std::string iface = "\"" + name() + "\"";
    const std::string mark = std::to_string(marks::kIkev2FwMark);

    std::string buf = nft::addTable();
    buf += nft::ensureChain("ike_raw_pre", "type filter hook prerouting priority -300;");
    buf += nft::ensureChain("ike_mangle_post", "type filter hook postrouting priority -150;");
    buf += nft::ensureChain("ike_mangle_pre", "type filter hook prerouting priority -150;");

    // Drop packets for the tunnel address that arrive outside the tunnel.
    buf += nft::rule("ike_raw_pre", "iifname != " + iface + " ip daddr " + ipAddress + " fib saddr type != local drop");

    // Carry the mark over to the server's replies. A decrypted packet inherits it from its outer packet
    // and would then fail the reverse path filter itself, so clear it there.
    buf += nft::rule("ike_mangle_post", "meta mark " + mark + " ct mark set meta mark");
    buf += nft::rule("ike_mangle_pre", "iifname " + iface + " meta mark set 0");
    buf += nft::rule("ike_mangle_pre", "iifname != " + iface + " ct mark " + mark + " meta mark set ct mark");

    return NftablesController::instance().run(buf);
}
