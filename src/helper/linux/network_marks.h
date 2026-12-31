#pragma once

#include <cstdint>

namespace marks {

// fwmark on the WireGuard socket so its encrypted endpoint packets bypass the VPN routing
// table; matched verbatim by the kill-switch firewall. Constant by design — the routing-table
// id may vary (see WireGuardController::getRoutingTable), this must not.
constexpr uint32_t kWireGuardFwMark = 51820;

// Starting id for the WireGuard policy-routing table search (see WireGuardController::getRoutingTable).
// Independent of the fwmark: this seed may vary as tables get probed, the mark must not. Same value
// as the WireGuard tools default; kept separate so the two concepts don't get coupled.
constexpr uint32_t kInitialRoutingTableId = 51820;

// fwmark OpenVPN applies to its own packets (--mark); matched by the kill-switch firewall.
constexpr uint32_t kOpenVpnFwMark = 20310;

// fwmark on the IKEv2 daemon's own packets and on the ESP packets of its tunnel, so they bypass the VPN
// routing table; matched by the kill-switch firewall.
constexpr uint32_t kIkev2FwMark = 20311;

// The routing table with the IKEv2 tunnel's default route, and the priority of the rule that selects it
// for packets without the mark. It must stay behind the rules of the cgroups-up script (up to 16385) and
// ahead of the main table's (32766).
constexpr uint32_t kIkev2RoutingTable = 20311;
constexpr uint32_t kIkev2RulePriority = 32765;

// Ties the IKEv2 tunnel's IPsec policies to its XFRM interface, so they apply to nothing else.
constexpr uint32_t kIkev2InterfaceId = 421;

} // namespace marks
