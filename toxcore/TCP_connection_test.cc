#include "TCP_connection.h"

#include <gtest/gtest.h>

#include <memory>

#include "../testing/support/public/simulation.hh"
#include "Messenger.h"
#include "crypto_core.h"
#include "net_crypto.h"
#include "network.h"
#include "tox.h"
#include "tox_struct.h"

namespace {

struct LanAddress {
    const char *ip;
    bool is_private;
};

class TcpLanRelays : public ::testing::TestWithParam<LanAddress> {
protected:
    void make_tox(bool local_discovery_enabled)
    {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        ASSERT_NE(opts, nullptr);
        tox_options_set_local_discovery_enabled(opts.get(), local_discovery_enabled);
        tox_ = node_->create_tox(opts.get());
        ASSERT_NE(tox_, nullptr);
        tcp_c_ = nc_get_tcp_c(tox_->m->net_crypto);

        uint8_t peer_pk[CRYPTO_PUBLIC_KEY_SIZE];
        random_bytes(&node_->c_random, peer_pk, sizeof(peer_pk));
        connection_ = new_tcp_connection_to(tcp_c_, peer_pk, 0);
        ASSERT_NE(connection_, -1);

        random_bytes(&node_->c_random, relay_pk_, sizeof(relay_pk_));
    }

    static IP_Port relay_address(const char *ip)
    {
        IP_Port ip_port = {};
        EXPECT_TRUE(addr_parse_ip(ip, &ip_port.ip));
        ip_port.port = net_htons(33445);
        return ip_port;
    }

    tox::test::Simulation sim_{1};
    std::unique_ptr<tox::test::SimulatedNode> node_ = sim_.create_node();
    tox::test::SimulatedNode::ToxPtr tox_;
    TCP_Connections *tcp_c_ = nullptr;
    int connection_ = -1;
    uint8_t relay_pk_[CRYPTO_PUBLIC_KEY_SIZE];
};

TEST_P(TcpLanRelays, AreRejectedFromPeersWithoutLocalDiscovery)
{
    make_tox(false);
    const IP_Port ip_port = relay_address(GetParam().ip);
    EXPECT_EQ(add_tcp_relay_connection(tcp_c_, connection_, &ip_port, relay_pk_), -1);
    EXPECT_EQ(tcp_connections_count(tcp_c_), 0);
}

TEST_P(TcpLanRelays, AreOnlyAcceptedFromPeersWithLocalDiscoveryIfPrivate)
{
    make_tox(true);
    const IP_Port ip_port = relay_address(GetParam().ip);
    EXPECT_EQ(add_tcp_relay_connection(tcp_c_, connection_, &ip_port, relay_pk_),
        GetParam().is_private ? 0 : -1);
}

TEST_P(TcpLanRelays, CanBeSharedWithPeersIfWeAddedThem)
{
    make_tox(false);
    const IP_Port ip_port = relay_address(GetParam().ip);
    ASSERT_EQ(add_tcp_relay_global(tcp_c_, &ip_port, relay_pk_), 0);
    EXPECT_EQ(add_tcp_relay_connection(tcp_c_, connection_, &ip_port, relay_pk_), 0);
}

INSTANTIATE_TEST_SUITE_P(Addresses, TcpLanRelays,
    ::testing::Values(LanAddress{"10.0.0.99", true}, LanAddress{"172.16.0.1", true},
        LanAddress{"192.168.1.1", true}, LanAddress{"100.64.0.1", true},
        LanAddress{"fd00::1", true}, LanAddress{"::ffff:10.0.0.99", true},
        LanAddress{"127.0.0.1", false}, LanAddress{"::1", false},
        LanAddress{"::ffff:127.0.0.1", false}, LanAddress{"169.254.0.1", false},
        LanAddress{"169.254.169.254", false}, LanAddress{"::ffff:169.254.169.254", false},
        LanAddress{"fe80::1", false}, LanAddress{"0.0.0.0", false}, LanAddress{"0.0.0.1", false},
        LanAddress{"::ffff:0.0.0.0", false}, LanAddress{"::", false}));

TEST_F(TcpLanRelays, PublicRelaysAreAcceptedWithoutLocalDiscovery)
{
    make_tox(false);

    for (const char *ip : {"20.0.0.1", "172.32.0.1", "2001:db8::1"}) {
        const IP_Port ip_port = relay_address(ip);
        random_bytes(&node_->c_random, relay_pk_, sizeof(relay_pk_));
        EXPECT_EQ(add_tcp_relay_connection(tcp_c_, connection_, &ip_port, relay_pk_), 0) << ip;
    }
}

}  // namespace
