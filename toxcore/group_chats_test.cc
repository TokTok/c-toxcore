// clang-format off
#include "group_chats.h"
// clang-format on

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "../testing/support/public/simulated_environment.hh"
#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "Messenger.h"
#include "bin_pack.h"
#include "bin_unpack.h"
#include "crypto_core.h"
#include "group_announce.h"
#include "group_common.h"
#include "logger.h"
#include "net.h"
#include "network.h"
#include "os_memory.h"
#include "tox.h"
#include "tox_private.h"
#include "tox_struct.h"

namespace {

constexpr uint8_t kGhRequest = 0x00;
constexpr uint8_t kGhResponse = 0x01;
constexpr uint8_t kHsInviteRequest = 0x00;
constexpr uint8_t kHsPeerInfoExchange = 0x01;
constexpr uint8_t kHjPublic = 0x00;
constexpr uint8_t kGfPeers = 0x01;
constexpr uint8_t kGfTopic = 0x02;

// Handshakes from new peers go straight into the host's UDP socket.
class GroupHandshake : public ::testing::Test {
protected:
    void SetUp() override
    {
        Tox_Options *opts = tox_options_new(nullptr);
        ASSERT_NE(opts, nullptr);
        tox_options_set_local_discovery_enabled(opts, false);

        Tox_Options_Testing testing_opts = {};
        testing_opts.operating_system = &host_->system;
        Tox_Err_New err;
        tox_ = tox_new_testing(opts, &err, &testing_opts, nullptr);
        tox_options_free(opts);
        ASSERT_EQ(err, TOX_ERR_NEW_OK);
        ASSERT_NE(tox_, nullptr);

        const uint8_t group_name[] = "flood";
        const uint8_t self_name[] = "host";
        Tox_Err_Group_New gerr;
        const uint32_t group_number = tox_group_new(tox_, TOX_GROUP_PRIVACY_STATE_PUBLIC,
            group_name, sizeof(group_name) - 1, self_name, sizeof(self_name) - 1, &gerr);
        ASSERT_EQ(gerr, TOX_ERR_GROUP_NEW_OK);

        // A public chat announces its key and address to anyone.
        chat_ = gc_get_group(tox_->m->group_handler, group_number);
        ASSERT_NE(chat_, nullptr);
        gc_get_self_public_key(chat_, host_pk_);

        socket_ = host_->node->get_primary_socket();
        ASSERT_NE(socket_, nullptr);

        sender_.ip.type = IP_TYPE_V4;
        sender_.ip.value.v4.uint32 = net_htonl(0x0a000002);
        sender_.port = net_htons(33446);
    }

    void TearDown() override { tox_kill(tox_); }

    void send_handshake(  //
        const uint8_t group_hs_type,  //
        const Extended_Public_Key &joiner_pk,  //
        const Extended_Secret_Key &joiner_sk,  //
        const uint8_t *sig_pk,  //
        const uint8_t hs_request_type = kHsInviteRequest)
    {
        uint8_t session_pk[ENC_PUBLIC_KEY_SIZE];
        uint8_t session_sk[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(rng(), session_pk, session_sk);

        // Without a TCP relay, the UDP source address is enough.
        uint8_t plain[1 + ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + 1 + 1];
        size_t n = 0;
        plain[n++] = group_hs_type;
        memcpy(plain + n, session_pk, ENC_PUBLIC_KEY_SIZE);
        n += ENC_PUBLIC_KEY_SIZE;
        memcpy(plain + n, sig_pk, SIG_PUBLIC_KEY_SIZE);
        n += SIG_PUBLIC_KEY_SIZE;
        plain[n++] = hs_request_type;
        plain[n++] = kHjPublic;

        uint8_t nonce[CRYPTO_NONCE_SIZE];
        random_nonce(rng(), nonce);

        uint8_t cipher[sizeof(plain) + CRYPTO_MAC_SIZE];
        const int clen = encrypt_data(
            &host_->c_memory, host_pk_, joiner_sk.enc, nonce, plain, sizeof(plain), cipher);
        ASSERT_EQ(clen, static_cast<int>(sizeof(cipher)));

        std::vector<uint8_t> packet;
        packet.push_back(NET_PACKET_GC_HANDSHAKE);
        packet.insert(packet.end(), joiner_pk.enc, joiner_pk.enc + ENC_PUBLIC_KEY_SIZE);
        packet.insert(packet.end(), host_pk_, host_pk_ + ENC_PUBLIC_KEY_SIZE);
        packet.insert(packet.end(), nonce, nonce + CRYPTO_NONCE_SIZE);
        packet.insert(packet.end(), cipher, cipher + sizeof(cipher));
        socket_->push_packet(std::move(packet), sender_);
    }

    void send_ack_under_zero_key(const uint8_t *sender_pk, uint64_t message_id)
    {
        const uint8_t zero_key[CRYPTO_SHARED_KEY_SIZE] = {0};
        uint8_t packet[MAX_GC_PACKET_CHUNK_SIZE];
        const int len
            = group_packet_wrap(tox_->m->log, &host_->c_memory, rng(), sender_pk, zero_key, packet,
                sizeof(packet), nullptr, 0, message_id, GP_HS_RESPONSE_ACK, NET_PACKET_GC_LOSSLESS);
        ASSERT_GT(len, 0);
        socket_->push_packet(std::vector<uint8_t>(packet, packet + len), sender_);
    }

    const Random *rng() const { return &host_->c_random; }

    tox::test::SimulatedEnvironment env_{12345};
    std::unique_ptr<tox::test::ScopedToxSystem> host_ = env_.create_node(0);
    Tox *tox_ = nullptr;
    GC_Chat *chat_ = nullptr;
    uint8_t host_pk_[ENC_PUBLIC_KEY_SIZE];
    tox::test::FakeUdpSocket *socket_ = nullptr;
    IP_Port sender_;
};

TEST_F(GroupHandshake, FloodDoesNotAddUnboundedPeers)
{
    const uint32_t peers_before = chat_->numpeers;

    constexpr int kFloodCount = 256;
    for (int i = 0; i < kFloodCount; ++i) {
        Extended_Public_Key joiner_pk;
        Extended_Secret_Key joiner_sk;
        ASSERT_TRUE(create_extended_keypair(&joiner_pk, &joiner_sk, rng()));
        send_handshake(kGhRequest, joiner_pk, joiner_sk, joiner_pk.sig);

        if (i % 16 == 15) {
            tox_iterate(tox_, nullptr);
        }
    }

    tox_iterate(tox_, nullptr);

    const uint32_t added = chat_->numpeers - peers_before;
    EXPECT_LT(added, 64u);
}

TEST_F(GroupHandshake, KeepsAtMostThePeerLimitOfUnconfirmedPeers)
{
    const uint32_t peers_before = chat_->numpeers;

    for (int i = 0; i < 2 * chat_->shared_state.maxpeers; ++i) {
        uint8_t peer_pk[ENC_PUBLIC_KEY_SIZE];
        random_bytes(rng(), peer_pk, sizeof(peer_pk));
        peer_add(chat_, nullptr, peer_pk);
    }

    EXPECT_EQ(chat_->numpeers - peers_before, chat_->shared_state.maxpeers);
}

TEST_F(GroupHandshake, LimitsUnconfirmedPeersInAGroupWithoutARealLimit)
{
    const uint32_t peers_before = chat_->numpeers;
    chat_->shared_state.maxpeers = UINT16_MAX;

    for (int i = 0; i < 2 * MAX_GC_UNCONFIRMED_PEERS; ++i) {
        uint8_t peer_pk[ENC_PUBLIC_KEY_SIZE];
        random_bytes(rng(), peer_pk, sizeof(peer_pk));
        peer_add(chat_, nullptr, peer_pk);
    }

    EXPECT_EQ(chat_->numpeers - peers_before, MAX_GC_UNCONFIRMED_PEERS);
}

TEST_F(GroupHandshake, NewPeersHaveNoMessageArrays)
{
    uint8_t peer_pk[ENC_PUBLIC_KEY_SIZE];
    random_bytes(rng(), peer_pk, sizeof(peer_pk));
    const int peer_number = peer_add(chat_, &sender_, peer_pk);
    ASSERT_GE(peer_number, 0);

    // We send it a handshake request.
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    const GC_Connection *gconn = get_gc_connection(chat_, peer_number);
    ASSERT_NE(gconn, nullptr);
    EXPECT_EQ(gconn->send_array, nullptr);
    EXPECT_EQ(gconn->recv_array, nullptr);
}

TEST_F(GroupHandshake, AddsANewPeer)
{
    const uint32_t peers_before = chat_->numpeers;

    Extended_Public_Key joiner_pk;
    Extended_Secret_Key joiner_sk;
    ASSERT_TRUE(create_extended_keypair(&joiner_pk, &joiner_sk, rng()));
    send_handshake(kGhRequest, joiner_pk, joiner_sk, joiner_pk.sig);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    EXPECT_EQ(chat_->numpeers, peers_before + 1);
}

TEST_F(GroupHandshake, DropsANewPeerWithTheWrongSignatureKey)
{
    const uint32_t peers_before = chat_->numpeers;

    Extended_Public_Key joiner_pk;
    Extended_Secret_Key joiner_sk;
    ASSERT_TRUE(create_extended_keypair(&joiner_pk, &joiner_sk, rng()));
    Extended_Public_Key other_pk;
    Extended_Secret_Key other_sk;
    ASSERT_TRUE(create_extended_keypair(&other_pk, &other_sk, rng()));
    send_handshake(kGhRequest, joiner_pk, joiner_sk, other_pk.sig);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    EXPECT_EQ(chat_->numpeers, peers_before);
}

TEST_F(GroupHandshake, AcceptsAResponseFromAPeerWeAdded)
{
    Extended_Public_Key peer_pk;
    Extended_Secret_Key peer_sk;
    ASSERT_TRUE(create_extended_keypair(&peer_pk, &peer_sk, rng()));
    const int peer_number = peer_add(chat_, &sender_, peer_pk.enc);
    ASSERT_GE(peer_number, 0);

    // We need to ask for a response first.
    tox_iterate(tox_, nullptr);
    send_handshake(kGhResponse, peer_pk, peer_sk, peer_pk.sig);
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    GC_Connection *gconn = get_gc_connection(chat_, peer_number);
    ASSERT_NE(gconn, nullptr);
    EXPECT_TRUE(gconn->handshaked);
}

TEST_F(GroupHandshake, DropsAResponseWithTheWrongSignatureKey)
{
    Extended_Public_Key peer_pk;
    Extended_Secret_Key peer_sk;
    ASSERT_TRUE(create_extended_keypair(&peer_pk, &peer_sk, rng()));
    const int peer_number = peer_add(chat_, &sender_, peer_pk.enc);
    ASSERT_GE(peer_number, 0);

    Extended_Public_Key other_pk;
    Extended_Secret_Key other_sk;
    ASSERT_TRUE(create_extended_keypair(&other_pk, &other_sk, rng()));

    // We need to ask for a response first.
    tox_iterate(tox_, nullptr);
    send_handshake(kGhResponse, peer_pk, peer_sk, other_pk.sig);
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    GC_Connection *gconn = get_gc_connection(chat_, peer_number);
    ASSERT_NE(gconn, nullptr);
    EXPECT_FALSE(gconn->handshaked);
}

TEST_F(GroupHandshake, DropsAnAckFromAPeerBeforeItsHandshake)
{
    Extended_Public_Key peer_pk;
    Extended_Secret_Key peer_sk;
    ASSERT_TRUE(create_extended_keypair(&peer_pk, &peer_sk, rng()));
    const int peer_number = peer_add(chat_, &sender_, peer_pk.enc);
    ASSERT_GE(peer_number, 0);

    const GC_Connection *gconn = get_gc_connection(chat_, peer_number);
    ASSERT_NE(gconn, nullptr);
    send_ack_under_zero_key(peer_pk.enc, gconn->received_message_id + 1);
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    gconn = get_gc_connection(chat_, peer_number);
    ASSERT_NE(gconn, nullptr);
    EXPECT_FALSE(gconn->handshaked);
}

TEST_F(GroupHandshake, DropsAnAckSentWithOurOwnKey)
{
    const GC_Connection *self = get_gc_connection(chat_, 0);
    ASSERT_NE(self, nullptr);
    const uint64_t received = self->received_message_id;

    send_ack_under_zero_key(host_pk_, received + 1);
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    self = get_gc_connection(chat_, 0);
    ASSERT_NE(self, nullptr);
    EXPECT_EQ(self->received_message_id, received);
    EXPECT_FALSE(self->handshaked);
}

TEST_F(GroupHandshake, DropsPeerDiscoveredViaAnnounce)
{
    // setup moderator alice
    Extended_Public_Key alice_pk;
    Extended_Secret_Key alice_sk;
    ASSERT_TRUE(create_extended_keypair(&alice_pk, &alice_sk, rng()));
    send_handshake(kGhRequest, alice_pk, alice_sk, alice_pk.sig);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    const int alice_number = get_peer_number_of_enc_pk(chat_, alice_pk.enc, false);
    ASSERT_GT(alice_number, 0);
    GC_Connection *alice_conn = get_gc_connection(chat_, alice_number);
    ASSERT_NE(alice_conn, nullptr);
    alice_conn->confirmed = true;
    alice_conn->handshaked = true;
    const GC_Peer_Id alice_id = chat_->group[alice_number].peer_id;
    ASSERT_EQ(gc_set_peer_role(tox_->m, chat_->group_number, alice_id, GR_MODERATOR), 0);

    // mallory is discovered via announce
    Extended_Public_Key mallory_pk;
    Extended_Secret_Key mallory_sk;
    ASSERT_TRUE(create_extended_keypair(&mallory_pk, &mallory_sk, rng()));

    GC_Announce announce{};
    memcpy(announce.peer_public_key, mallory_pk.enc, ENC_PUBLIC_KEY_SIZE);
    announce.ip_port_is_set = true;
    announce.ip_port.ip.type = IP_TYPE_V4;
    announce.ip_port.ip.value.v4.uint32 = net_htonl(0x0a000002);
    announce.ip_port.port = net_htons(33446);

    ASSERT_EQ(gc_add_peers_from_announces(chat_, &announce, 1), 1);

    const int mallory_number = get_peer_number_of_enc_pk(chat_, mallory_pk.enc, false);
    ASSERT_GT(mallory_number, 0);

    // the host sends a handshake request to mallory
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    // mallory wrongly responds with alice's sig key
    send_handshake(kGhResponse, mallory_pk, mallory_sk, alice_pk.sig);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    // mallory's sig key doesnt match its encryption key
    GC_Connection *mallory_conn = get_gc_connection(chat_, mallory_number);
    ASSERT_NE(mallory_conn, nullptr);
    EXPECT_FALSE(mallory_conn->handshaked);
}

constexpr char kPassword[] = "hunter2";

// A stranger contacts the host, who is in a group with a password.
class GroupPassword : public GroupHandshake {
protected:
    void SetUp() override
    {
        GroupHandshake::SetUp();
        // We pass no user data, which the Tox callback needs.
        gc_callback_peer_join(tox_->m, nullptr);
        ASSERT_TRUE(tox_group_set_password(tox_, chat_->group_number,
            reinterpret_cast<const uint8_t *>(kPassword), sizeof(kPassword) - 1, nullptr));

        ASSERT_TRUE(create_extended_keypair(&peer_pk_, &peer_sk_, rng()));
        send_handshake(kGhRequest, peer_pk_, peer_sk_, peer_pk_.sig);
        for (int i = 0; i < 5; ++i) {
            tox_iterate(tox_, nullptr);
        }
        peer_number_ = get_peer_number_of_enc_pk(chat_, peer_pk_.enc, false);
        ASSERT_NE(conn(), nullptr);
    }

    GC_Connection *conn() { return get_gc_connection(chat_, peer_number_); }

    GC_Connection &connection()
    {
        GC_Connection *gconn = conn();
        if (gconn == nullptr) {
            std::abort();
        }
        return *gconn;
    }

    bool handle(uint8_t packet_type, const std::vector<uint8_t> &data = {})
    {
        return handle_gc_lossless_helper(tox_->m->group_handler, chat_, peer_number_, data.data(),
            data.size(), packet_type, nullptr);
    }

    static std::vector<uint8_t> packed_password(const char *password)
    {
        const size_t length = strlen(password);
        std::vector<uint8_t> data(sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE);
        net_pack_u16(data.data(), length);
        memcpy(data.data() + sizeof(uint16_t), password, length);
        return data;
    }

    static std::vector<uint8_t> packed_peer_info()
    {
        std::vector<uint8_t> info(sizeof(uint16_t) + MAX_GC_NICK_SIZE + 1);
        info[1] = 1;
        info[2] = 'a';
        return info;
    }

    int count_sent(uint8_t packet_type)
    {
        const GC_Connection *gconn = conn();
        const GC_Message_Array_Entry *array = gconn == nullptr ? nullptr : gconn->send_array;
        if (array == nullptr) {
            return 0;
        }
        return std::count_if(
            array, array + GCC_BUFFER_SIZE, [=](const GC_Message_Array_Entry &entry) {
                return entry.time_added != 0 && entry.packet_type == packet_type;
            });
    }

    bool sent(uint8_t packet_type) { return count_sent(packet_type) > 0; }

    bool sent_password()
    {
        const GC_Connection *gconn = conn();
        const GC_Message_Array_Entry *array = gconn == nullptr ? nullptr : gconn->send_array;
        const std::string password = kPassword;
        return array != nullptr
            && std::any_of(
                array, array + GCC_BUFFER_SIZE, [&](const GC_Message_Array_Entry &entry) {
                    const uint8_t *const data = entry.data;
                    const uint8_t *const end = data + entry.data_length;
                    return entry.time_added != 0
                        && std::search(data, end, password.begin(), password.end()) != end;
                });
    }

    Extended_Public_Key peer_pk_;
    Extended_Secret_Key peer_sk_;
    int peer_number_ = -1;
};

TEST_F(GroupPassword, IsNotSentAfterAHandshake)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    const GC_Connection *gconn = conn();
    ASSERT_NE(gconn, nullptr);
    EXPECT_TRUE(gconn->handshaked);
    EXPECT_FALSE(sent_password());
}

TEST_F(GroupPassword, IsNotSentInPeerInfo)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    handle(GP_PEER_INFO_REQUEST);
    EXPECT_FALSE(sent_password());
}

TEST_F(GroupPassword, IsNotSentAfterAnInviteResponseWeDidNotRequest)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    // Later than the last sync request, which we only send every few seconds.
    chat_->last_sync_request = 0;
    handle(GP_INVITE_RESPONSE);
    EXPECT_FALSE(sent_password());
}

TEST_F(GroupPassword, IsNotSentAfterAHandshakeResponseWeDidNotRequest)
{
    for (const uint8_t request_type : {kHsInviteRequest, kHsPeerInfoExchange}) {
        send_handshake(kGhResponse, peer_pk_, peer_sk_, peer_pk_.sig, request_type);
        for (int i = 0; i < 5; ++i) {
            tox_iterate(tox_, nullptr);
        }
        EXPECT_FALSE(sent_password());
    }
}

TEST_F(GroupPassword, IsNotSentAfterAWrongPassword)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    EXPECT_FALSE(handle(GP_INVITE_REQUEST, packed_password("hunter3")));
    EXPECT_FALSE(sent(GP_INVITE_REQUEST));
    EXPECT_FALSE(sent_password());
}

TEST_F(GroupPassword, DoesNotSendInviteRequestWhenGroupIsFull)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    chat_->shared_state.maxpeers = 1;
    EXPECT_FALSE(handle(GP_INVITE_REQUEST, packed_password(kPassword)));
    EXPECT_FALSE(sent(GP_INVITE_REQUEST));
    EXPECT_FALSE(sent_password());
    EXPECT_TRUE(connection().pending_delete);
}

TEST_F(GroupPassword, ClearsNeedsPasswordWhenPasswordIsRemovedBeforePeerInfo)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(connection().needs_password);
    ASSERT_TRUE(tox_group_set_password(tox_, chat_->group_number, nullptr, 0, nullptr));

    ASSERT_TRUE(handle(GP_PEER_INFO_RESPONSE, packed_peer_info()));
    EXPECT_TRUE(connection().confirmed);
    EXPECT_FALSE(connection().needs_password);
    EXPECT_TRUE(sent(GP_INVITE_REQUEST));
    EXPECT_EQ(count_sent(GP_PEER_INFO_RESPONSE), 1);

    ASSERT_TRUE(handle(GP_PEER_INFO_REQUEST));
    EXPECT_EQ(count_sent(GP_PEER_INFO_RESPONSE), 2);
}

TEST_F(GroupPassword, ClearsNeedsPasswordWhenAnnouncedByASyncedPeer)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(connection().needs_password);

    uint8_t member_pk[ENC_PUBLIC_KEY_SIZE];
    random_bytes(rng(), member_pk, sizeof(member_pk));
    const int member = peer_add(chat_, &sender_, member_pk);
    ASSERT_GE(member, 0);
    GC_Connection *member_conn = get_gc_connection(chat_, member);
    ASSERT_NE(member_conn, nullptr);
    member_conn->sync_requested = true;

    GC_Announce announce{};
    memcpy(announce.peer_public_key, peer_pk_.enc, ENC_PUBLIC_KEY_SIZE);
    announce.ip_port_is_set = true;
    announce.ip_port = sender_;
    std::vector<uint8_t> data(GCA_ANNOUNCE_MAX_SIZE);
    const int len = gca_pack_announce(chat_->log, data.data(), data.size(), &announce);
    ASSERT_GT(len, 0);
    data.resize(len);

    ASSERT_TRUE(handle_gc_lossless_helper(tox_->m->group_handler, chat_, member, data.data(),
        data.size(), GP_SYNC_RESPONSE, nullptr));
    EXPECT_FALSE(connection().needs_password);
    EXPECT_EQ(count_sent(GP_PEER_INFO_RESPONSE), 1);

    ASSERT_TRUE(handle(GP_PEER_INFO_REQUEST));
    EXPECT_EQ(count_sent(GP_PEER_INFO_RESPONSE), 2);
}

TEST_F(GroupPassword, IgnoresDuplicateHandshakeResponseAck)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(handle(GP_INVITE_REQUEST, packed_password(kPassword)));
    ASSERT_FALSE(connection().needs_password);

    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    EXPECT_FALSE(connection().needs_password);
    ASSERT_TRUE(handle(GP_PEER_INFO_REQUEST));
    EXPECT_TRUE(sent(GP_PEER_INFO_RESPONSE));
}

TEST_F(GroupPassword, DoesNotLeakNewPasswordOnDuplicateHandshakeResponseAck)
{
    ASSERT_TRUE(tox_group_set_password(tox_, chat_->group_number, nullptr, 0, nullptr));
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(connection().handshaked);
    ASSERT_FALSE(connection().needs_password);

    ASSERT_TRUE(tox_group_set_password(tox_, chat_->group_number,
        reinterpret_cast<const uint8_t *>(kPassword), sizeof(kPassword) - 1, nullptr));
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    EXPECT_FALSE(sent_password());
}

TEST_F(GroupPassword, RetriesHeldBackInviteRequestIfSendFails)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(connection().needs_password);

    const uint16_t saved_start = connection().send_array_start;
    connection().send_array_start = (connection().send_message_id + 1) % GCC_BUFFER_SIZE;
    EXPECT_FALSE(handle(GP_INVITE_REQUEST, packed_password(kPassword)));
    EXPECT_FALSE(sent(GP_INVITE_REQUEST));

    connection().send_array_start = saved_start;
    ASSERT_TRUE(handle(GP_INVITE_REQUEST, packed_password(kPassword)));
    EXPECT_TRUE(sent(GP_INVITE_REQUEST));
    EXPECT_TRUE(sent_password());
}

TEST_F(GroupPassword, IsSentOnceThePeerSentIt)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(handle(GP_INVITE_REQUEST, packed_password(kPassword)));
    EXPECT_TRUE(sent(GP_INVITE_RESPONSE));
    EXPECT_TRUE(sent(GP_INVITE_REQUEST));
    EXPECT_TRUE(sent_password());
    ASSERT_TRUE(handle(GP_PEER_INFO_REQUEST));
    EXPECT_TRUE(sent(GP_PEER_INFO_RESPONSE));
}

// The founder has set it. If both of us wait, we never connect.
TEST_F(GroupPassword, IsSentToTheFounder)
{
    chat_->shared_state.founder_public_key = peer_pk_;
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    EXPECT_TRUE(sent_password());
}

// We don't know yet who is in the group.
TEST_F(GroupPassword, IsSentIfWeAreNew)
{
    chat_->shared_state.version = 0;
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    EXPECT_TRUE(sent_password());
}

TEST_F(GroupPassword, IsSentToAPeerWeContacted)
{
    Extended_Public_Key pk;
    Extended_Secret_Key sk;
    ASSERT_TRUE(create_extended_keypair(&pk, &sk, rng()));
    peer_number_ = peer_add(chat_, &sender_, pk.enc);
    ASSERT_GE(peer_number_, 0);

    // We send it a handshake request.
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }
    send_handshake(kGhResponse, pk, sk, pk.sig);
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }
    EXPECT_TRUE(sent_password());
}

class GroupInviteAccepted : public ::testing::Test {
protected:
    void SetUp() override
    {
        Tox_Options *opts = tox_options_new(nullptr);
        ASSERT_NE(opts, nullptr);
        tox_options_set_local_discovery_enabled(opts, false);

        Tox_Options_Testing testing_opts = {};
        testing_opts.operating_system = &host_->system;
        Tox_Err_New err;
        tox_ = tox_new_testing(opts, &err, &testing_opts, nullptr);
        tox_options_free(opts);
        ASSERT_EQ(err, TOX_ERR_NEW_OK);
        ASSERT_NE(tox_, nullptr);

        const Random *rng = &host_->c_random;

        // A new friend that we have no IP address or TCP relays for.
        uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE];
        uint8_t friend_sk[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(rng, friend_pk, friend_sk);
        Tox_Err_Friend_Add ferr;
        friend_number_ = tox_friend_add_norequest(tox_, friend_pk, &ferr);
        ASSERT_EQ(ferr, TOX_ERR_FRIEND_ADD_OK);

        const uint8_t group_name[] = "invite";
        const uint8_t self_name[] = "host";
        Tox_Err_Group_New gerr;
        const uint32_t group_number = tox_group_new(tox_, TOX_GROUP_PRIVACY_STATE_PRIVATE,
            group_name, sizeof(group_name) - 1, self_name, sizeof(self_name) - 1, &gerr);
        ASSERT_EQ(gerr, TOX_ERR_GROUP_NEW_OK);

        chat_ = gc_get_group(tox_->m->group_handler, group_number);
        ASSERT_NE(chat_, nullptr);

        ASSERT_TRUE(tox_group_get_chat_id(tox_, group_number, data_, nullptr));
        random_bytes(rng, data_ + CHAT_ID_SIZE, ENC_PUBLIC_KEY_SIZE);
    }

    void TearDown() override { tox_kill(tox_); }

    bool accept()
    {
        return handle_gc_invite_accepted_packet(
            tox_->m->group_handler, static_cast<int>(friend_number_), data_, sizeof(data_));
    }

    tox::test::SimulatedEnvironment env_{12345};
    std::unique_ptr<tox::test::ScopedToxSystem> host_ = env_.create_node(0);
    Tox *tox_ = nullptr;
    GC_Chat *chat_ = nullptr;
    uint32_t friend_number_ = 0;
    uint8_t data_[GC_JOIN_DATA_LENGTH];
};

TEST_F(GroupInviteAccepted, IgnoresAFriendWeDidNotInvite)
{
    const uint32_t peers_before = chat_->numpeers;
    EXPECT_FALSE(accept());
    EXPECT_EQ(chat_->numpeers, peers_before);
}

TEST_F(GroupInviteAccepted, KeepsTheInvitedPeerUntilItsAddressIsKnown)
{
    // Record the invite the way tox_group_invite_friend does.
    chat_->saved_invites[0] = static_cast<int32_t>(friend_number_);

    const uint32_t peers_before = chat_->numpeers;
    accept();
    ASSERT_EQ(chat_->numpeers, peers_before + 1);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    // The peer stays until do_handshakes can get the friend's IP address.
    ASSERT_EQ(chat_->numpeers, peers_before + 1);
    const GC_Connection *gconn = get_gc_connection(chat_, static_cast<int>(peers_before));
    ASSERT_NE(gconn, nullptr);
    EXPECT_FALSE(gconn->pending_delete);
    EXPECT_EQ(gconn->friend_number, static_cast<int>(friend_number_));
}

// We answer sync requests from a peer only once in 12 seconds.
class GroupNewPeer : public GroupHandshake {
protected:
    void SetUp() override
    {
        GroupHandshake::SetUp();
        // We pass no user data, which the Tox callback needs.
        gc_callback_peer_join(tox_->m, nullptr);
        alice_ = add_peer();
        bob_ = add_peer();
    }

    int add_peer()
    {
        uint8_t pk[ENC_PUBLIC_KEY_SIZE];
        random_bytes(rng(), pk, sizeof(pk));
        const int peer_number = peer_add(chat_, &sender_, pk);
        connection(peer_number).handshaked = true;
        return peer_number;
    }

    GC_Connection &connection(int peer_number)
    {
        GC_Connection *gconn = get_gc_connection(chat_, peer_number);
        if (gconn == nullptr) {
            std::abort();
        }
        return *gconn;
    }

    void receive(int from, const std::vector<uint8_t> &data, uint8_t packet_type)
    {
        EXPECT_TRUE(handle_gc_lossless_helper(
            tox_->m->group_handler, chat_, from, data.data(), data.size(), packet_type, nullptr));
    }

    void asks_for_peers(int peer_number) { receive(peer_number, {0, kGfPeers}, GP_SYNC_REQUEST); }

    void joins(int peer_number)
    {
        std::vector<uint8_t> info(sizeof(uint16_t) + MAX_GC_NICK_SIZE + 1);
        info[1] = 1;
        info[2] = 'a';
        receive(peer_number, info, GP_PEER_INFO_RESPONSE);
        EXPECT_TRUE(connection(peer_number).confirmed);
    }

    int count_sent(int to, uint8_t packet_type, const uint8_t *_Nullable pk)
    {
        const GC_Message_Array_Entry *queue = connection(to).send_array;
        if (queue == nullptr) {
            return 0;
        }
        return std::count_if(queue, queue + GCC_BUFFER_SIZE, [&](const auto &entry) {
            return entry.packet_type == packet_type
                && (pk == nullptr
                    || (entry.data_length > ENC_PUBLIC_KEY_SIZE
                        && std::memcmp(entry.data, pk, ENC_PUBLIC_KEY_SIZE) == 0));
        });
    }

    std::vector<uint8_t> announce_of_new_peer()
    {
        GC_Announce announce{};
        random_bytes(rng(), announce.peer_public_key, ENC_PUBLIC_KEY_SIZE);
        announce.ip_port_is_set = true;
        announce.ip_port = sender_;
        std::vector<uint8_t> data(GCA_ANNOUNCE_MAX_SIZE);
        const int length = gca_pack_announce(chat_->log, data.data(), data.size(), &announce);
        EXPECT_GT(length, 0);
        data.resize(std::max(length, 0));
        return data;
    }

    // Counts how many times we sent one peer to another.
    int times_sent(int peer_number, int to)
    {
        return count_sent(to, GP_SYNC_RESPONSE, connection(peer_number).addr.public_key.enc);
    }

    int alice_ = -1;
    int bob_ = -1;
};

TEST_F(GroupNewPeer, IsSentToAPeerThatJoinsAtTheSameTime)
{
    asks_for_peers(alice_);
    asks_for_peers(bob_);
    joins(bob_);
    EXPECT_EQ(times_sent(bob_, alice_), 1);
    joins(alice_);
    EXPECT_EQ(times_sent(alice_, bob_), 0);
}

TEST_F(GroupNewPeer, IsNotSentToPeersInItsPeerList)
{
    asks_for_peers(alice_);
    joins(alice_);
    asks_for_peers(bob_);
    EXPECT_EQ(times_sent(alice_, bob_), 1);
    joins(bob_);
    EXPECT_EQ(times_sent(bob_, alice_), 0);
}

TEST_F(GroupNewPeer, IsSentAfterJoiningThroughAnotherPeer)
{
    asks_for_peers(alice_);
    joins(alice_);
    joins(bob_);
    EXPECT_EQ(times_sent(bob_, alice_), 1);

    // Alice can ask us again now.
    const int carol = add_peer();
    connection(alice_).last_sync_response -= GC_PING_TIMEOUT;
    joins(carol);
    EXPECT_EQ(times_sent(carol, alice_), 0);
}

TEST_F(GroupNewPeer, IsNotSentToMembersWhenWeJoin)
{
    connection(alice_).pending_handshake_type = kHsPeerInfoExchange;
    connection(bob_).pending_handshake_type = kHsPeerInfoExchange;
    joins(alice_);
    asks_for_peers(alice_);
    joins(bob_);
    EXPECT_EQ(times_sent(bob_, alice_), 0);
}

// Bob is a member. He lets us in and sends us three others.
TEST_F(GroupNewPeer, GetsOurInfoOnce)
{
    receive(bob_, {}, GP_INVITE_RESPONSE);
    for (int i = 0; i < 3; ++i) {
        receive(bob_, announce_of_new_peer(), GP_SYNC_RESPONSE);
    }
    tox_iterate(tox_, nullptr);
    EXPECT_EQ(count_sent(bob_, GP_PEER_INFO_RESPONSE, nullptr), 1);
    EXPECT_EQ(count_sent(bob_, GP_PEER_INFO_REQUEST, nullptr), 1);
}

// Bob comes back before he times out.
TEST_F(GroupNewPeer, GetsOurInfoAgainAfterARestart)
{
    connection(bob_).confirmed = true;
    receive(bob_, {}, GP_INVITE_RESPONSE);
    tox_iterate(tox_, nullptr);
    EXPECT_EQ(count_sent(bob_, GP_PEER_INFO_RESPONSE, nullptr), 1);
}

// We and Alice found each other before we got into the group. Bob is a member.
TEST_F(GroupNewPeer, ExchangesPeerInfoWhenAnotherPeerSendsIt)
{
    GC_Announce announce{};
    std::memcpy(
        announce.peer_public_key, connection(alice_).addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);
    announce.ip_port_is_set = true;
    announce.ip_port = sender_;
    std::vector<uint8_t> data(GCA_ANNOUNCE_MAX_SIZE);
    const int length = gca_pack_announce(chat_->log, data.data(), data.size(), &announce);
    ASSERT_GT(length, 0);
    data.resize(length);

    connection(bob_).sync_requested = true;
    EXPECT_EQ(count_sent(alice_, GP_PEER_INFO_RESPONSE, nullptr), 0);
    receive(bob_, data, GP_SYNC_RESPONSE);
    EXPECT_EQ(count_sent(alice_, GP_PEER_INFO_RESPONSE, nullptr), 1);
    // Once is enough.
    receive(bob_, data, GP_SYNC_RESPONSE);
    EXPECT_EQ(count_sent(alice_, GP_PEER_INFO_RESPONSE, nullptr), 1);
}

TEST_F(GroupNewPeer, DeletesAllPendingPeersInOneIteration)
{
    ASSERT_EQ(chat_->numpeers, 3u);
    connection(alice_).pending_delete = true;
    connection(bob_).pending_delete = true;

    // First iteration arms delete_this_iteration on both peers.
    tox_iterate(tox_, nullptr);
    // Second iteration must delete both peers without skipping the swapped-in peer.
    tox_iterate(tox_, nullptr);
    EXPECT_EQ(chat_->numpeers, 1u);
}

class GroupSyncFlood : public GroupHandshake {
protected:
    void SetUp() override
    {
        GroupHandshake::SetUp();

        // Anyone can complete the handshake in a public chat.
        uint8_t peer_pk[ENC_PUBLIC_KEY_SIZE];
        random_bytes(rng(), peer_pk, sizeof(peer_pk));
        peer_number_ = peer_add(chat_, nullptr, peer_pk);
        ASSERT_GT(peer_number_, 0);
    }

    // Sends sync responses from the peer, each announcing a new peer.
    void send_sync_responses(int count)
    {
        for (int i = 0; i < count; ++i) {
            GC_Announce announce{};
            random_bytes(rng(), announce.peer_public_key, ENC_PUBLIC_KEY_SIZE);
            announce.ip_port_is_set = true;
            announce.ip_port.ip.type = IP_TYPE_V4;
            announce.ip_port.ip.value.v4 = get_ip4_loopback();
            announce.ip_port.port = net_htons(33445);

            uint8_t data[GCA_ANNOUNCE_MAX_SIZE];
            const int len = gca_pack_announce(chat_->log, data, sizeof(data), &announce);
            ASSERT_GT(len, 0);

            handle_gc_lossless_helper(
                tox_->m->group_handler, chat_, peer_number_, data, len, GP_SYNC_RESPONSE, nullptr);
        }
    }

    int peer_number_ = -1;
};

TEST_F(GroupSyncFlood, IgnoresSyncResponsesItDidNotRequest)
{
    const uint32_t peers_before = chat_->numpeers;
    send_sync_responses(256);
    EXPECT_EQ(chat_->numpeers, peers_before);
}

TEST_F(GroupSyncFlood, AcceptsAtMostThePeerLimitForOneRequest)
{
    GC_Connection *gconn = get_gc_connection(chat_, peer_number_);
    ASSERT_NE(gconn, nullptr);
    // We only ask confirmed peers to sync.
    gconn->confirmed = true;
    gconn->sync_requested = true;

    const uint32_t peers_before = chat_->numpeers;
    send_sync_responses(256);
    EXPECT_EQ(chat_->numpeers - peers_before, chat_->shared_state.maxpeers);
}

TEST_F(GroupHandshake, CanJoinAGroupAgainRightAfterLeavingItWhileDisconnected)
{
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(tox_, chat_->group_number, chat_id, nullptr));
    ASSERT_TRUE(tox_group_disconnect(tox_, chat_->group_number, nullptr));

    ASSERT_TRUE(tox_group_leave(tox_, chat_->group_number, nullptr, 0, nullptr));
    EXPECT_EQ(gc_get_group_by_public_key(tox_->m->group_handler, chat_id), nullptr);

    const uint8_t name[] = "host";
    Tox_Err_Group_Join err;
    const uint32_t group_number
        = tox_group_join(tox_, chat_id, name, sizeof(name) - 1, nullptr, 0, &err);
    ASSERT_EQ(err, TOX_ERR_GROUP_JOIN_OK);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    // We didn't get back the group we left, and the new one is still there.
    const GC_Chat *chat = gc_get_group_by_public_key(tox_->m->group_handler, chat_id);
    ASSERT_NE(chat, nullptr);
    EXPECT_EQ(chat->group_number, group_number);
    EXPECT_NE(gc_get_self_role(chat), GR_FOUNDER);
}

// Alice has a group. Bob can't join it on the first try.
class GroupJoinRetry : public ::testing::Test {
protected:
    struct Client {
        std::unique_ptr<tox::test::SimulatedNode> node;
        tox::test::SimulatedNode::ToxPtr tox;
        std::vector<uint8_t> saved;
        std::vector<uint8_t> invite;
        int joined = 0;
        int refused = 0;
    };

    void SetUp() override
    {
        sim_.net().add_filter([this](const tox::test::Packet &p) {
            return !drop_group_packets_ || p.is_tcp || p.data.empty()
                || p.data[0] < NET_PACKET_GC_HANDSHAKE || p.data[0] > NET_PACKET_GC_LOSSY;
        });
        for (Client *client : {&dht_, &alice_, &bob_}) {
            client->node = sim_.create_node();
            start(*client);
        }
        befriend(alice_, bob_);
        befriend(bob_, alice_);
        ASSERT_TRUE(run_until([this]() { return connected(alice_) && connected(bob_); }));
    }

    // Create a client and load the data we saved before.
    void start(Client &client)
    {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_local_discovery_enabled(opts.get(), false);
        tox_options_set_experimental_groups_persistence(opts.get(), true);
        if (!client.saved.empty()) {
            tox_options_set_savedata_type(opts.get(), TOX_SAVEDATA_TYPE_TOX_SAVE);
            tox_options_set_savedata_data(opts.get(), client.saved.data(), client.saved.size());
        }
        client.tox = client.node->create_tox(opts.get());
        ASSERT_NE(client.tox, nullptr);

        uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_dht_id(dht_.tox.get(), dht_id);
        char ip[TOX_INET_ADDRSTRLEN];
        ip_parse_addr(&dht_.node->ip, ip, sizeof(ip));
        tox_bootstrap(
            client.tox.get(), ip, tox_self_get_udp_port(dht_.tox.get(), nullptr), dht_id, nullptr);

        tox_callback_group_invite(client.tox.get(),
            [](Tox *, uint32_t, const uint8_t *data, size_t length, const uint8_t *, size_t,
                void *self) { static_cast<Client *>(self)->invite.assign(data, data + length); });
        tox_callback_group_self_join(client.tox.get(),
            [](Tox *, uint32_t, void *self) { ++static_cast<Client *>(self)->joined; });
        tox_callback_group_join_fail(
            client.tox.get(), [](Tox *, uint32_t, Tox_Group_Join_Fail, void *self) {
                ++static_cast<Client *>(self)->refused;
            });
    }

    static void stop(Client &client)
    {
        client.saved.resize(tox_get_savedata_size(client.tox.get()));
        tox_get_savedata(client.tox.get(), client.saved.data());
        client.tox.reset();
    }

    static void befriend(const Client &from, const Client &to)
    {
        uint8_t public_key[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_public_key(to.tox.get(), public_key);
        tox_friend_add_norequest(from.tox.get(), public_key, nullptr);
    }

    static bool connected(const Client &client)
    {
        return tox_friend_get_connection_status(client.tox.get(), 0, nullptr)
            != TOX_CONNECTION_NONE;
    }

    bool run_until(const std::function<bool()> &condition, uint64_t timeout_ms = 60000)
    {
        sim_.run_until(
            [&]() {
                for (Client *client : {&dht_, &alice_, &bob_}) {
                    if (client->tox != nullptr && client != asleep_) {
                        tox_iterate(client->tox.get(), client);
                    }
                }
                return condition();
            },
            timeout_ms);
        return condition();
    }

    void run_for(uint64_t ms)
    {
        run_until([]() { return false; }, ms);
    }

    uint32_t new_group(Tox_Group_Privacy_State privacy_state)
    {
        return tox_group_new(
            alice_.tox.get(), privacy_state, kName, sizeof(kName), kName, sizeof(kName), nullptr);
    }

    void invite_bob(uint32_t group_number)
    {
        bob_.invite.clear();
        ASSERT_TRUE(tox_group_invite_friend(alice_.tox.get(), group_number, 0, nullptr));
        ASSERT_TRUE(run_until([this]() { return !bob_.invite.empty(); }))
            << "Bob didn't get the invite";
    }

    void accept_invite(const std::string &password)
    {
        Tox_Err_Group_Invite_Accept err;
        tox_group_invite_accept(bob_.tox.get(), 0, bob_.invite.data(), bob_.invite.size(), kName,
            sizeof(kName), reinterpret_cast<const uint8_t *>(password.data()), password.size(),
            &err);
        ASSERT_EQ(err, TOX_ERR_GROUP_INVITE_ACCEPT_OK);
    }

    static constexpr uint8_t kName[] = {'t', 'e', 's', 't'};
    bool drop_group_packets_ = false;
    tox::test::Simulation sim_{1};
    Client dht_;
    Client alice_;
    Client bob_;
    const Client *asleep_ = nullptr;
};

TEST_F(GroupJoinRetry, StaysInAGroupWhereNobodyWasOnline)
{
    const uint32_t group_number = new_group(TOX_GROUP_PRIVACY_STATE_PUBLIC);
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice_.tox.get(), group_number, chat_id, nullptr));
    stop(alice_);

    Tox_Err_Group_Join err;
    tox_group_join(bob_.tox.get(), chat_id, kName, sizeof(kName), nullptr, 0, &err);
    ASSERT_EQ(err, TOX_ERR_GROUP_JOIN_OK);
    run_for(20000);
    stop(bob_);
    start(bob_);
    EXPECT_EQ(tox_group_get_group_list_size(bob_.tox.get()), 1);

    start(alice_);
    EXPECT_TRUE(run_until([this]() { return bob_.joined > 0; }));
}

TEST_F(GroupJoinRetry, ConnectsToTheInviterLater)
{
    invite_bob(new_group(TOX_GROUP_PRIVACY_STATE_PRIVATE));
    drop_group_packets_ = true;
    accept_invite("");
    run_for(2 * GC_UNCONFIRMED_PEER_TIMEOUT * 1000);
    ASSERT_EQ(bob_.joined, 0);
    stop(bob_);
    start(bob_);

    // Nobody else may know about the group, so Bob doesn't look for it in the DHT.
    const GC_Chat *chat = gc_get_group(bob_.tox->m->group_handler, 0);
    ASSERT_NE(chat, nullptr);
    EXPECT_EQ(chat->friend_connection_id, -1);

    drop_group_packets_ = false;
    EXPECT_TRUE(run_until([this]() { return bob_.joined > 0; }));
}

TEST_F(GroupJoinRetry, ConnectsToAnInviterWhoAnswersLate)
{
    invite_bob(new_group(TOX_GROUP_PRIVACY_STATE_PRIVATE));
    asleep_ = &alice_;
    accept_invite("");
    run_for((GC_UNCONFIRMED_PEER_TIMEOUT + 5) * 1000);

    asleep_ = nullptr;
    EXPECT_TRUE(run_until([this]() { return bob_.joined > 0; }));
}

TEST_F(GroupJoinRetry, IgnoresAnswersFromFriendsWhoDidNotInviteUs)
{
    befriend(bob_, dht_);
    invite_bob(new_group(TOX_GROUP_PRIVACY_STATE_PRIVATE));
    asleep_ = &alice_;
    accept_invite("");
    run_for((GC_UNCONFIRMED_PEER_TIMEOUT + 5) * 1000);

    const GC_Session *c = bob_.tox->m->group_handler;
    std::vector<uint8_t> answer(TOX_GROUP_CHAT_ID_SIZE + ENC_PUBLIC_KEY_SIZE, 1);
    ASSERT_TRUE(tox_group_get_chat_id(bob_.tox.get(), 0, answer.data(), nullptr));
    EXPECT_EQ(handle_gc_invite_confirmed_packet(c, 1, answer.data(), answer.size()), -3);
}

TEST_F(GroupJoinRetry, AcceptsAnInviteAgainAfterAWrongPassword)
{
    const uint32_t group_number = new_group(TOX_GROUP_PRIVACY_STATE_PRIVATE);
    ASSERT_TRUE(
        tox_group_set_password(alice_.tox.get(), group_number, kName, sizeof(kName), nullptr));
    invite_bob(group_number);
    accept_invite("");
    ASSERT_TRUE(run_until([this]() { return bob_.refused > 0; }));

    invite_bob(group_number);
    accept_invite("test");
    EXPECT_TRUE(run_until([this]() { return bob_.joined > 0; }));
    EXPECT_EQ(tox_group_get_group_list_size(bob_.tox.get()), 1);
}

TEST(GcGroupLoad, LeavesNoGroupWhenTheSavedStateIsCutShort)
{
    Tox_Options *opts = tox_options_new(nullptr);
    ASSERT_NE(opts, nullptr);
    tox_options_set_local_discovery_enabled(opts, false);

    Tox_Err_New err;
    Tox *tox = tox_new(opts, &err);
    tox_options_free(opts);
    ASSERT_EQ(err, TOX_ERR_NEW_OK);
    ASSERT_NE(tox, nullptr);

    const uint8_t group_name[] = "saved";
    const uint8_t self_name[] = "host";
    Tox_Err_Group_New gerr;
    const uint32_t group_number = tox_group_new(tox, TOX_GROUP_PRIVACY_STATE_PRIVATE, group_name,
        sizeof(group_name) - 1, self_name, sizeof(self_name) - 1, &gerr);
    ASSERT_EQ(gerr, TOX_ERR_GROUP_NEW_OK);

    GC_Session *c = tox->m->group_handler;
    const GC_Chat *chat = gc_get_group(c, group_number);
    ASSERT_NE(chat, nullptr);

    bin_pack_cb *save = [](const void *obj, const Logger *logger, Bin_Pack *bp) {
        gc_group_save(static_cast<const GC_Chat *>(obj), bp);
        return true;
    };
    bin_unpack_cb *load = [](void *obj, Bin_Unpack *bu) {
        return gc_group_load(static_cast<GC_Session *>(obj), bu) >= 0;
    };
    const uint32_t size = bin_pack_obj_size(save, chat, chat->log);
    std::vector<uint8_t> saved(size);
    ASSERT_TRUE(bin_pack_obj(save, chat, chat->log, saved.data(), size));

    const uint32_t groups = gc_count_groups(c);
    // Loading may move `c->chats`, and `chat` with it.
    const Memory *mem = chat->mem;

    // Cut the saved state off halfway, and again in the saved peers, which are
    // loaded last.
    for (const uint32_t length : {size / 2, size - 2}) {
        EXPECT_FALSE(bin_unpack_obj(mem, load, c, saved.data(), length));
        EXPECT_EQ(gc_count_groups(c), groups);
    }

    tox_kill(tox);
}

// Fills a saved peer with a fully-formed UDP address and TCP relay so that it
// survives a pack/unpack round-trip unambiguously.
void fill_saved_peer(GC_SavedPeerInfo *peer)
{
    peer->ip_port.ip.type = IP_TYPE_V4;
    peer->ip_port.ip.value.v4.uint8[0] = 0x7f;
    peer->ip_port.ip.value.v4.uint8[3] = 0x01;
    peer->ip_port.port = 0x1234;

    peer->tcp_relay.ip_port.ip.type = IP_TYPE_V4;
    peer->tcp_relay.ip_port.ip.value.v4.uint8[0] = 0x7f;
    peer->tcp_relay.ip_port.ip.value.v4.uint8[3] = 0x02;
    peer->tcp_relay.ip_port.port = 0x1234;
    std::memset(peer->tcp_relay.public_key, 0xab, sizeof(peer->tcp_relay.public_key));

    std::memset(peer->public_key, 0xcd, sizeof(peer->public_key));
}

// The host made Alice a moderator and Bob an observer. Then Alice made Bob a user
// again.
class GroupFormerModerator : public GroupHandshake {
protected:
    void SetUp() override
    {
        GroupHandshake::SetUp();
        // We pass no user data, which the Tox callback needs.
        gc_callback_moderation(tox_->m, nullptr);
        ASSERT_TRUE(create_extended_keypair(&alice_pk_, &alice_sk_, rng()));
        ASSERT_TRUE(create_extended_keypair(&bob_pk_, &bob_sk_, rng()));
        alice_ = add_member(alice_pk_, alice_sk_);
        const int bob = add_member(bob_pk_, bob_sk_);
        ASSERT_EQ(set_role(alice_, GR_MODERATOR), 0);
        ASSERT_EQ(set_role(bob, GR_OBSERVER), 0);
        old_list_ = pack_list();
        old_creds_ = moderation().sanctions_creds;
        ASSERT_TRUE(as_alice([this] {
            return sanctions_list_remove_observer(&moderation(), bob_pk_.enc, nullptr);
        }));
        ASSERT_TRUE(signed_by(alice_pk_.sig));
    }

    Moderation &moderation() { return chat_->moderation; }

    int add_member(const Extended_Public_Key &pk, const Extended_Secret_Key &sk)
    {
        send_handshake(kGhRequest, pk, sk, pk.sig);
        for (int i = 0; i < 5; ++i) {
            tox_iterate(tox_, nullptr);
        }
        const int peer_number = get_peer_number_of_enc_pk(chat_, pk.enc, false);
        GC_Connection *gconn = get_gc_connection(chat_, peer_number);
        EXPECT_NE(gconn, nullptr);
        if (gconn != nullptr) {
            gconn->confirmed = true;
            gconn->handshaked = true;
        }
        return peer_number;
    }

    int set_role(int peer_number, Group_Role role)
    {
        return gc_set_peer_role(
            tox_->m, chat_->group_number, chat_->group[peer_number].peer_id, role);
    }

    // Change our list as if we got it from Alice.
    bool as_alice(const std::function<bool()> &change)
    {
        const Moderation self = moderation();
        std::memcpy(moderation().self_public_sig_key, alice_pk_.sig, SIG_PUBLIC_KEY_SIZE);
        moderation().self_secret_sig_key = alice_sk_.sig;
        const bool result = change();
        std::memcpy(
            moderation().self_public_sig_key, self.self_public_sig_key, SIG_PUBLIC_KEY_SIZE);
        moderation().self_secret_sig_key = self.self_secret_sig_key;
        return result;
    }

    bool signed_by(const uint8_t *sig_pk)
    {
        return std::memcmp(moderation().sanctions_creds.sig_pk, sig_pk, SIG_PUBLIC_KEY_SIZE) == 0;
    }

    std::vector<uint8_t> pack_list()
    {
        const uint16_t num = moderation().num_sanctions;
        std::vector<uint8_t> data(
            sizeof(uint16_t) + num * MOD_SANCTION_PACKED_SIZE + MOD_SANCTIONS_CREDS_SIZE);
        net_pack_u16(data.data(), num);
        EXPECT_GT(
            sanctions_list_pack(data.data() + sizeof(uint16_t), data.size() - sizeof(uint16_t),
                moderation().sanctions, num, &moderation().sanctions_creds),
            0);
        return data;
    }

    // Any member may send us the list.
    void receive_old_list()
    {
        EXPECT_TRUE(handle_gc_lossless_helper(tox_->m->group_handler, chat_, alice_,
            old_list_.data(), old_list_.size(), GP_SANCTIONS_LIST, nullptr));
    }

    // Check whether we ask a peer with the old list for the state.
    bool asks_for_state()
    {
        const GC_Connection *gconn = get_gc_connection(chat_, alice_);
        return gconn != nullptr
            && gc_make_sync_flags(chat_, gconn, chat_->peers_checksum, 0,
                   chat_->shared_state.version, old_creds_.version, old_creds_.checksum,
                   chat_->topic_info.version, chat_->topic_info.checksum)
            != 0;
    }

    Extended_Public_Key alice_pk_{};
    Extended_Secret_Key alice_sk_{};
    Extended_Public_Key bob_pk_{};
    Extended_Secret_Key bob_sk_{};
    int alice_ = -1;
    std::vector<uint8_t> old_list_;
    Mod_Sanction_Creds old_creds_{};
};

TEST_F(GroupFormerModerator, ListCountsWhileModerator)
{
    EXPECT_FALSE(asks_for_state());
    receive_old_list();
    EXPECT_TRUE(signed_by(alice_pk_.sig));
    EXPECT_EQ(moderation().num_sanctions, 0);
}

TEST_F(GroupFormerModerator, ListIsReplacedByAnOlderOne)
{
    ASSERT_TRUE(mod_list_remove_entry(&moderation(), alice_pk_.sig));
    EXPECT_TRUE(asks_for_state());
    receive_old_list();
    EXPECT_EQ(moderation().sanctions_creds.version, old_creds_.version);
    EXPECT_EQ(moderation().num_sanctions, 1);
}

TEST_F(GroupFormerModerator, StateIsRequestedAgainAfterTheDemotion)
{
    // We ignored the old list in the last answer.
    GC_Connection *gconn = get_gc_connection(chat_, alice_);
    ASSERT_NE(gconn, nullptr);
    gc_state_sync_requested(gconn, old_creds_.checksum);
    gc_state_sync_answered(gconn);
    EXPECT_FALSE(asks_for_state());
    ASSERT_TRUE(mod_list_remove_entry(&moderation(), alice_pk_.sig));
    EXPECT_TRUE(asks_for_state());
}

TEST_F(GroupFormerModerator, ListWithTheirEntryIsReplacedByAnOlderOne)
{
    ASSERT_TRUE(as_alice([this] {
        Mod_Sanction sanction;
        return sanctions_list_make_entry(&moderation(), bob_pk_.enc, &sanction, SA_OBSERVER);
    }));
    ASSERT_TRUE(sanctions_list_make_creds(&moderation()));
    ASSERT_FALSE(signed_by(alice_pk_.sig));

    ASSERT_TRUE(mod_list_remove_entry(&moderation(), alice_pk_.sig));
    receive_old_list();
    EXPECT_EQ(moderation().sanctions_creds.version, old_creds_.version);
}

TEST_F(GroupFormerModerator, ListIsSignedAgainByTheFounder)
{
    const uint32_t version = moderation().sanctions_creds.version;
    ASSERT_EQ(set_role(alice_, GR_USER), 0);
    EXPECT_TRUE(signed_by(moderation().founder_public_sig_key));
    EXPECT_EQ(moderation().sanctions_creds.version, version + 1);
}

// A saved-peers blob loaded from disk can describe more peers than the fixed
// chat->saved_peers[GC_MAX_SAVED_PEERS] array holds. unpack_gc_saved_peers must
// stop at the array bound rather than writing past it.
TEST(UnpackGcSavedPeers, DoesNotOverflowSavedPeersArray)
{
    Logger *log = logger_new(os_memory());

    auto src = std::make_unique<GC_Chat>();
    src->log = log;
    fill_saved_peer(&src->saved_peers[0]);

    // Encode one peer to obtain the wire bytes of a single entry.
    std::array<uint8_t, 256> entry{};
    uint16_t entry_len = 0;
    ASSERT_EQ(pack_gc_saved_peers(src.get(), entry.data(), entry.size(), &entry_len), 1);
    ASSERT_GT(entry_len, 0);

    // Sanity: one entry decodes back to exactly one saved peer.
    auto one = std::make_unique<GC_Chat>();
    one->log = log;
    ASSERT_EQ(unpack_gc_saved_peers(one.get(), entry.data(), entry_len), 1);

    // Build a blob describing far more peers than the array can hold.
    const int peer_count = GC_MAX_SAVED_PEERS + 200;
    std::vector<uint8_t> blob;
    blob.reserve(static_cast<std::size_t>(peer_count) * entry_len);
    for (int i = 0; i < peer_count; ++i) {
        blob.insert(blob.end(), entry.begin(), entry.begin() + entry_len);
    }
    ASSERT_LE(blob.size(), static_cast<std::size_t>(UINT16_MAX));

    auto dst = std::make_unique<GC_Chat>();
    dst->log = log;
    const int unpacked
        = unpack_gc_saved_peers(dst.get(), blob.data(), static_cast<uint16_t>(blob.size()));

    EXPECT_LE(unpacked, GC_MAX_SAVED_PEERS);

    logger_kill(log);
}

TEST(UnpackGcSavedPeers, DoesNotTakeAKeyForARelay)
{
    Logger *log = logger_new(os_memory());

    // A relay starts with one of these bytes, but a public key can as well.
    for (const uint8_t first_byte : {TOX_AF_INET, TOX_AF_INET6, TOX_TCP_INET, TOX_TCP_INET6}) {
        auto src = std::make_unique<GC_Chat>();
        src->log = log;
        src->self_public_key.enc[0] = 1;

        for (uint8_t i = 0; i < 2; ++i) {
            fill_saved_peer(&src->saved_peers[i]);
            src->saved_peers[i].tcp_relay = Node_format{};
            src->saved_peers[i].public_key[0] = first_byte;
            src->saved_peers[i].public_key[1] = i;
        }

        std::array<uint8_t, 512> data{};
        uint16_t length = 0;
        ASSERT_EQ(pack_gc_saved_peers(src.get(), data.data(), data.size(), &length), 2);

        auto dst = std::make_unique<GC_Chat>();
        dst->log = log;
        dst->self_public_key = src->self_public_key;
        EXPECT_EQ(unpack_gc_saved_peers(dst.get(), data.data(), length), 2);

        for (uint8_t i = 0; i < 2; ++i) {
            EXPECT_TRUE(pk_equal(dst->saved_peers[i].public_key, src->saved_peers[i].public_key));
            EXPECT_TRUE(ipport_equal(&dst->saved_peers[i].ip_port, &src->saved_peers[i].ip_port));
            EXPECT_FALSE(ipport_isset(&dst->saved_peers[i].tcp_relay.ip_port));
        }
    }

    logger_kill(log);
}

TEST_F(GroupHandshake, DoesNotConnectToTheMissingRelayOfASavedPeer)
{
    int num_tcp_packets = 0;
    env_.simulation().net().add_observer(
        [&](const tox::test::Packet &packet) { num_tcp_packets += packet.is_tcp ? 1 : 0; });

    GC_SavedPeerInfo *saved_peer = &chat_->saved_peers[0];
    saved_peer->ip_port = sender_;
    random_bytes(rng(), saved_peer->public_key, ENC_PUBLIC_KEY_SIZE);

    std::array<uint8_t, 256> data{};
    uint16_t length = 0;
    ASSERT_EQ(pack_gc_saved_peers(chat_, data.data(), data.size(), &length), 1);
    ASSERT_EQ(unpack_gc_saved_peers(chat_, data.data(), length), 1);
    ASSERT_EQ(gc_rejoin_group(tox_->m->group_handler, chat_, nullptr, 0), 0);

    for (int i = 0; i < 100 && get_gc_connection(chat_, 1) == nullptr; ++i) {
        env_.advance_time(1000);
        tox_iterate(tox_, nullptr);
    }

    // We still try to connect to the peer itself.
    EXPECT_NE(get_gc_connection(chat_, 1), nullptr);
    EXPECT_EQ(num_tcp_packets, 0);
}

// Peers and topic are the same here, so any sync flag we get is GF_STATE.
uint16_t state_sync_flags(const GC_Chat *chat, const GC_Connection *gconn, uint32_t sstate_version,
    uint16_t roles_checksum)
{
    return gc_make_sync_flags(chat, gconn, chat->peers_checksum, 0, sstate_version,
        chat->moderation.sanctions_creds.version, roles_checksum, chat->topic_info.version,
        chat->topic_info.checksum);
}

// A peer that is connected to different peers than us always sends a different
// roles checksum, so asking it for the state again doesn't help.
TEST(GcGetSyncFlags, AsksForTheStateOnceForEachRolesChecksum)
{
    auto chat = std::make_unique<GC_Chat>();
    chat->shared_state.version = 1;
    GC_Connection gconn{};

    EXPECT_NE(state_sync_flags(chat.get(), &gconn, 1, 5), 0);

    // Keep asking until the peer answers. It may have dropped the request.
    gc_state_sync_requested(&gconn, 5);
    EXPECT_NE(state_sync_flags(chat.get(), &gconn, 1, 5), 0);

    gc_state_sync_answered(&gconn);
    EXPECT_EQ(state_sync_flags(chat.get(), &gconn, 1, 5), 0);
    EXPECT_NE(state_sync_flags(chat.get(), &gconn, 1, 6), 0);
    EXPECT_NE(state_sync_flags(chat.get(), &gconn, 2, 5), 0);
}

// The founder locked and unlocked the topic while we were offline.
TEST(GcGetSyncFlags, AsksForTheTopicIfOursIsFromBeforeALock)
{
    auto chat = std::make_unique<GC_Chat>();
    chat->topic_info.version = 3;
    chat->topic_info.checksum = 100;
    chat->shared_state.topic_lock = 5;
    const GC_Connection gconn{};

    const auto topic_sync_flags = [&](uint32_t topic_version, uint16_t topic_checksum) {
        return gc_make_sync_flags(
            chat.get(), &gconn, chat->peers_checksum, 0, 0, 0, 0, topic_version, topic_checksum);
    };
    EXPECT_NE(topic_sync_flags(5, 50), 0);

    chat->topic_info.version = 5;
    EXPECT_EQ(topic_sync_flags(5, 50), 0);
    EXPECT_NE(topic_sync_flags(5, 150), 0);
}

// The network delivers a copy of every group handshake packet between Alice and Bob 3 seconds
// late, after they have connected. They must stay connected.
TEST(GroupNetwork, StaysConnectedWhenAHandshakeArrivesAgain)
{
    tox::test::Simulation sim{1};

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);

    constexpr uint16_t kDhtPort = 20001;
    auto dht_node = sim.create_node();
    tox_options_set_start_port(opts.get(), kDhtPort);
    tox_options_set_end_port(opts.get(), kDhtPort);
    auto dht = dht_node->create_tox(opts.get());
    ASSERT_NE(dht, nullptr);
    uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(dht.get(), dht_id);
    char dht_ip[TOX_INET_ADDRSTRLEN];
    ip_parse_addr(&dht_node->ip, dht_ip, sizeof(dht_ip));

    tox_options_set_start_port(opts.get(), 33445);
    tox_options_set_end_port(opts.get(), 33445);
    auto alice_node = sim.create_node();
    auto alice = alice_node->create_tox(opts.get());
    auto bob_node = sim.create_node();
    auto bob = bob_node->create_tox(opts.get());
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    for (Tox *tox : {alice.get(), bob.get()}) {
        ASSERT_TRUE(tox_bootstrap(tox, dht_ip, kDhtPort, dht_id, nullptr));
    }

    struct Peer {
        uint64_t joined_at = 0;
        int received = 0;
        int exits = 0;
    } a, b;

    // Where and when each copy arrives.
    auto copies = std::make_shared<std::vector<std::pair<IP, uint64_t>>>();
    static constexpr uint64_t kCopyDelay = 3000;
    sim.net().add_duplicator([a_ip = alice_node->ip, b_ip = bob_node->ip, copies](
                                 const tox::test::Packet &p) -> std::optional<uint64_t> {
        const bool between = (ip_equal(&p.from.ip, &a_ip) && ip_equal(&p.to.ip, &b_ip))
            || (ip_equal(&p.from.ip, &b_ip) && ip_equal(&p.to.ip, &a_ip));
        if (p.is_tcp || !between || p.data.empty() || p.data[0] != NET_PACKET_GC_HANDSHAKE) {
            return std::nullopt;
        }
        copies->emplace_back(p.to.ip, p.delivery_time + kCopyDelay);
        return kCopyDelay;
    });

    const uint8_t name[] = "test";
    const uint32_t group = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PUBLIC, name,
        sizeof(name) - 1, name, sizeof(name) - 1, nullptr);
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), group, chat_id, nullptr));

    struct PeerCtx {
        tox::test::Simulation *sim;
        Peer *peer;
    } a_ctx{&sim, &a}, b_ctx{&sim, &b};
    const auto on_join = [](Tox *, uint32_t, uint32_t, void *user_data) {
        auto *ctx = static_cast<PeerCtx *>(user_data);
        ctx->peer->joined_at = ctx->sim->clock().current_time_ms();
    };
    const auto on_exit = [](Tox *, uint32_t, uint32_t, Tox_Group_Exit_Type, const uint8_t *, size_t,
                             const uint8_t *, size_t,
                             void *user_data) { ++static_cast<PeerCtx *>(user_data)->peer->exits; };
    const auto on_message
        = [](Tox *, uint32_t, uint32_t, Tox_Message_Type, const uint8_t *, size_t, uint32_t,
              void *user_data) { ++static_cast<PeerCtx *>(user_data)->peer->received; };
    for (Tox *tox : {alice.get(), bob.get()}) {
        tox_callback_group_peer_join(tox, on_join);
        tox_callback_group_peer_exit(tox, on_exit);
        tox_callback_group_message(tox, on_message);
    }

    const auto run_until = [&](std::function<bool()> condition, uint64_t timeout_ms) {
        sim.run_until(
            [&]() {
                tox_iterate(dht.get(), nullptr);
                tox_iterate(alice.get(), &a_ctx);
                tox_iterate(bob.get(), &b_ctx);
                return condition();
            },
            timeout_ms);
    };

    run_until([]() { return false; }, 30000);
    Tox_Err_Group_Join err_join;
    const uint32_t bob_group
        = tox_group_join(bob.get(), chat_id, name, sizeof(name) - 1, nullptr, 0, &err_join);
    ASSERT_EQ(err_join, TOX_ERR_GROUP_JOIN_OK);
    run_until([&]() { return a.joined_at != 0 && b.joined_at != 0; }, 120000);
    ASSERT_NE(a.joined_at, 0);
    ASSERT_NE(b.joined_at, 0);
    run_until([]() { return false; }, 2 * kCopyDelay);

    // Make sure a copy arrived after they connected, or this test checks nothing.
    const bool late_copy = std::any_of(copies->begin(), copies->end(), [&](const auto &copy) {
        const uint64_t joined_at
            = ip_equal(&copy.first, &alice_node->ip) ? a.joined_at : b.joined_at;
        return copy.second > joined_at;
    });
    ASSERT_TRUE(late_copy) << "no handshake copy arrived after its peer joined";

    for (int i = 0; i < 10; ++i) {
        const uint8_t msg[] = "m";
        tox_group_send_message(alice.get(), group, TOX_MESSAGE_TYPE_NORMAL, msg, 1, nullptr);
        tox_group_send_message(bob.get(), bob_group, TOX_MESSAGE_TYPE_NORMAL, msg, 1, nullptr);
    }
    // Long enough for them to time each other out if the connection broke.
    run_until([]() { return false; }, (GC_CONFIRMED_PEER_TIMEOUT + 10) * 1000);

    EXPECT_EQ(a.received, 10);
    EXPECT_EQ(b.received, 10);
    EXPECT_EQ(a.exits, 0);
    EXPECT_EQ(b.exits, 0);
}

// The peers accept each other at about the same time, after they first ping the founder.
TEST(GroupNetwork, PeersThatJoinTogetherConnectWithoutATimeout)
{
    tox::test::Simulation sim{1};

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);

    constexpr uint32_t kPeers = 5;
    std::vector<std::unique_ptr<tox::test::SimulatedNode>> nodes;
    std::vector<tox::test::SimulatedNode::ToxPtr> toxes;
    for (uint32_t i = 0; i < kPeers; ++i) {
        nodes.push_back(sim.create_node());
        toxes.push_back(nodes.back()->create_tox(opts.get()));
        ASSERT_NE(toxes.back(), nullptr);
    }
    uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(toxes[0].get(), dht_id);
    char ip[TOX_INET_ADDRSTRLEN];
    ip_parse_addr(&nodes[0]->ip, ip, sizeof(ip));
    const uint16_t port = tox_self_get_udp_port(toxes[0].get(), nullptr);
    for (uint32_t i = 1; i < kPeers; ++i) {
        ASSERT_TRUE(tox_bootstrap(toxes[i].get(), ip, port, dht_id, nullptr));
    }

    const auto run_until = [&](std::function<bool()> condition, uint64_t timeout_ms) {
        sim.run_until(
            [&]() {
                for (const auto &tox : toxes) {
                    tox_iterate(tox.get(), nullptr);
                }
                return condition();
            },
            timeout_ms);
    };
    const auto confirmed_peers = [&](uint32_t i) {
        const GC_Chat *chat = gc_get_group(toxes[i]->m->group_handler, 0);
        uint32_t count = 0;
        if (chat == nullptr) {
            return count;
        }
        for (uint32_t peer = 1; peer < chat->numpeers; ++peer) {
            const GC_Connection *gconn = get_gc_connection(chat, peer);
            if (gconn != nullptr && gconn->confirmed) {
                ++count;
            }
        }
        return count;
    };
    const auto any_connected = [&]() {
        for (uint32_t i = 0; i < kPeers; ++i) {
            if (confirmed_peers(i) > 0) {
                return true;
            }
        }
        return false;
    };
    const auto all_connected = [&]() {
        for (uint32_t i = 0; i < kPeers; ++i) {
            if (confirmed_peers(i) != kPeers - 1) {
                return false;
            }
        }
        return true;
    };

    run_until([]() { return false; }, 10000);
    const uint8_t name[] = "test";
    ASSERT_NE(tox_group_new(toxes[0].get(), TOX_GROUP_PRIVACY_STATE_PUBLIC, name, sizeof(name) - 1,
                  name, sizeof(name) - 1, nullptr),
        UINT32_MAX);
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(toxes[0].get(), 0, chat_id, nullptr));
    for (uint32_t i = 1; i < kPeers; ++i) {
        Tox_Err_Group_Join err;
        tox_group_join(toxes[i].get(), chat_id, name, sizeof(name) - 1, nullptr, 0, &err);
        ASSERT_EQ(err, TOX_ERR_GROUP_JOIN_OK);
    }

    run_until(any_connected, 120000);
    ASSERT_TRUE(any_connected());
    run_until(all_connected, 2 * GC_PING_TIMEOUT * 1000);
    for (uint32_t i = 0; i < kPeers; ++i) {
        EXPECT_EQ(confirmed_peers(i), kPeers - 1) << "peer " << i;
    }
}

// Alice is alone in the group when she restarts, and Bob can't sync her after he joins.
TEST(GroupNetwork, KeepsNewPeersAfterARestart)
{
    tox::test::Simulation sim{1};

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);
    tox_options_set_experimental_groups_persistence(opts.get(), true);

    const std::unique_ptr<tox::test::SimulatedNode> alice_node = sim.create_node();
    const std::unique_ptr<tox::test::SimulatedNode> bob_node = sim.create_node();
    tox::test::SimulatedNode::ToxPtr alice = alice_node->create_tox(opts.get());
    const tox::test::SimulatedNode::ToxPtr bob = bob_node->create_tox(opts.get());
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);

    const auto run_until = [&](const std::function<bool()> &condition, uint64_t timeout_ms) {
        sim.run_until(
            [&]() {
                tox_iterate(alice.get(), nullptr);
                tox_iterate(bob.get(), nullptr);
                return condition();
            },
            timeout_ms);
        return condition();
    };
    const auto connect_to_bob = [&]() {
        uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_dht_id(bob.get(), dht_id);
        char ip[TOX_INET_ADDRSTRLEN];
        ip_parse_addr(&bob_node->ip, ip, sizeof(ip));
        tox_bootstrap(alice.get(), ip, tox_self_get_udp_port(bob.get(), nullptr), dht_id, nullptr);
        return run_until(
            [&]() {
                return tox_friend_get_connection_status(alice.get(), 0, nullptr)
                    != TOX_CONNECTION_NONE
                    && tox_friend_get_connection_status(bob.get(), 0, nullptr)
                    != TOX_CONNECTION_NONE;
            },
            60000);
    };
    uint8_t public_key[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(bob.get(), public_key);
    tox_friend_add_norequest(alice.get(), public_key, nullptr);
    tox_self_get_public_key(alice.get(), public_key);
    tox_friend_add_norequest(bob.get(), public_key, nullptr);

    const uint8_t name[] = "test";
    const uint32_t group_number = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, name,
        sizeof(name) - 1, name, sizeof(name) - 1, nullptr);
    ASSERT_NE(group_number, UINT32_MAX);
    std::vector<uint8_t> saved(tox_get_savedata_size(alice.get()));
    tox_get_savedata(alice.get(), saved.data());
    tox_options_set_savedata_type(opts.get(), TOX_SAVEDATA_TYPE_TOX_SAVE);
    tox_options_set_savedata_data(opts.get(), saved.data(), saved.size());
    alice.reset();
    alice = alice_node->create_tox(opts.get());
    ASSERT_NE(alice, nullptr);
    ASSERT_TRUE(connect_to_bob());

    tox_callback_group_invite(bob.get(),
        [](Tox *tox, uint32_t friend_number, const uint8_t *data, size_t length, const uint8_t *,
            size_t, void *) {
            const uint8_t bob_name[] = "bob";
            tox_group_invite_accept(tox, friend_number, data, length, bob_name,
                sizeof(bob_name) - 1, nullptr, 0, nullptr);
        });
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), group_number, 0, nullptr));
    const auto bob_has_alice = [&]() {
        const GC_Chat *chat = gc_get_group(bob->m->group_handler, 0);
        const GC_Connection *gconn = chat == nullptr ? nullptr : get_gc_connection(chat, 1);
        return gconn != nullptr && gconn->confirmed;
    };
    ASSERT_TRUE(run_until(bob_has_alice, 60000));
    EXPECT_FALSE(
        run_until([&]() { return !bob_has_alice(); }, 2 * GC_CONFIRMED_PEER_TIMEOUT * 1000));
}

// Bob gets the id that the connection of the group had while it was public.
TEST(GroupNetwork, KeepsAFriendWhoGotTheOldIdOfAGroup)
{
    tox::test::Simulation sim{12345};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);

    const uint8_t name[] = "test";
    const uint32_t group = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PUBLIC, name,
        sizeof(name) - 1, name, sizeof(name) - 1, nullptr);
    ASSERT_TRUE(
        tox_group_set_privacy_state(alice.get(), group, TOX_GROUP_PRIVACY_STATE_PRIVATE, nullptr));
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    ASSERT_TRUE(tox_group_leave(alice.get(), group, nullptr, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return false;
        },
        1000);

    EXPECT_NE(tox_friend_get_connection_status(bob.get(), 0, nullptr), TOX_CONNECTION_NONE);
}

// The founder and three members, who can all set the topic.
class GroupTopic : public ::testing::Test {
protected:
    static constexpr uint32_t kPeers = 4;

    void SetUp() override
    {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_local_discovery_enabled(opts.get(), false);

        for (uint32_t i = 0; i < kPeers; ++i) {
            nodes_.push_back(sim_.create_node());
            toxes_.push_back(nodes_.back()->create_tox(opts.get()));
            ASSERT_NE(toxes_.back(), nullptr);
        }
        uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_dht_id(toxes_[0].get(), dht_id);
        char ip[TOX_INET_ADDRSTRLEN];
        ip_parse_addr(&nodes_[0]->ip, ip, sizeof(ip));
        for (uint32_t i = 1; i < kPeers; ++i) {
            ASSERT_TRUE(tox_bootstrap(toxes_[i].get(), ip,
                tox_self_get_udp_port(toxes_[0].get(), nullptr), dht_id, nullptr));
        }
        run_until([]() { return false; }, 10000);

        const uint8_t name[] = "test";
        ASSERT_EQ(tox_group_new(toxes_[0].get(), TOX_GROUP_PRIVACY_STATE_PUBLIC, name,
                      sizeof(name) - 1, name, sizeof(name) - 1, nullptr),
            0);
        ASSERT_TRUE(
            tox_group_set_topic_lock(toxes_[0].get(), 0, TOX_GROUP_TOPIC_LOCK_DISABLED, nullptr));
        uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
        ASSERT_TRUE(tox_group_get_chat_id(toxes_[0].get(), 0, chat_id, nullptr));
        for (uint32_t i = 1; i < kPeers; ++i) {
            ASSERT_EQ(tox_group_join(
                          toxes_[i].get(), chat_id, name, sizeof(name) - 1, nullptr, 0, nullptr),
                0);
        }
        ASSERT_TRUE(run_until([this]() { return all_connected(); }, 120000));
    }

    bool run_until(const std::function<bool()> &condition, uint64_t timeout_ms)
    {
        sim_.run_until(
            [&]() {
                for (const auto &tox : toxes_) {
                    tox_iterate(tox.get(), nullptr);
                }
                return condition();
            },
            timeout_ms);
        return condition();
    }

    GC_Chat &chat(uint32_t i)
    {
        GC_Chat *chat = gc_get_group(toxes_[i]->m->group_handler, 0);
        if (chat == nullptr) {
            std::abort();
        }
        return *chat;
    }

    GC_Connection &connection_to(uint32_t i, uint32_t peer)
    {
        GC_Connection *gconn = get_gc_connection(
            &chat(i), get_peer_number_of_enc_pk(&chat(i), chat(peer).self_public_key.enc, false));
        if (gconn == nullptr) {
            std::abort();
        }
        return *gconn;
    }

    bool all_connected()
    {
        for (uint32_t i = 0; i < kPeers; ++i) {
            for (uint32_t peer = 0; peer < kPeers; ++peer) {
                if (get_peer_number_of_enc_pk(&chat(i), chat(peer).self_public_key.enc, true)
                    == -1) {
                    return false;
                }
            }
        }
        return true;
    }

    void set_topic(uint32_t i, const std::string &topic)
    {
        ASSERT_TRUE(tox_group_set_topic(toxes_[i].get(), 0,
            reinterpret_cast<const uint8_t *>(topic.data()), topic.size(), nullptr));
    }

    void make_observer(uint32_t i)
    {
        const int peer_number
            = get_peer_number_of_enc_pk(&chat(0), chat(i).self_public_key.enc, true);
        ASSERT_GT(peer_number, 0);
        ASSERT_EQ(
            gc_set_peer_role(toxes_[0]->m, 0, chat(0).group[peer_number].peer_id, GR_OBSERVER), 0);
        run_until([]() { return false; }, 3000);
    }

    void lock_topic(Tox_Group_Topic_Lock lock)
    {
        ASSERT_TRUE(tox_group_set_topic_lock(toxes_[0].get(), 0, lock, nullptr));
    }

    std::string topic(uint32_t i)
    {
        return std::string(
            reinterpret_cast<const char *>(chat(i).topic_info.topic), chat(i).topic_info.length);
    }

    tox::test::Simulation sim_{1};
    std::vector<std::unique_ptr<tox::test::SimulatedNode>> nodes_;
    std::vector<tox::test::SimulatedNode::ToxPtr> toxes_;
};

TEST_F(GroupTopic, IsTheSameForAllAfterSeveralMembersChangeIt)
{
    for (int round = 0; round < 10; ++round) {
        for (uint32_t i = 1; i < kPeers; ++i) {
            set_topic(i, "round " + std::to_string(round) + " from " + std::to_string(i));
        }
        run_until([]() { return false; }, 3000);
        for (uint32_t i = 1; i < kPeers; ++i) {
            EXPECT_EQ(topic(i), topic(0)) << "round " << round << ", member " << i;
        }
    }
}

TEST_F(GroupTopic, IsNotTakenFromPeersWhoCanNotSetIt)
{
    set_topic(1, "ours");
    run_until([]() { return false; }, 3000);

    // Somebody who doesn't know the password never gets confirmed.
    for (uint32_t i = 0; i < 3; ++i) {
        connection_to(i, 3).confirmed = false;
    }
    set_topic(3, "stranger");
    run_until([]() { return false; }, 1000);
    for (uint32_t i = 0; i < 3; ++i) {
        EXPECT_EQ(topic(i), "ours") << "member " << i;
        connection_to(i, 3).confirmed = true;
    }

    // An observer who changed their client can sign a topic with a new key.
    make_observer(3);
    GC_Chat &observer = chat(3);
    Extended_Public_Key public_key;
    Extended_Secret_Key secret_key;
    ASSERT_TRUE(create_extended_keypair(&public_key, &secret_key, observer.rng));
    memcpy(observer.self_public_key.sig, public_key.sig, sizeof(public_key.sig));
    memcpy(observer.secrets->self_secret_key.sig, secret_key.sig, sizeof(secret_key.sig));
    observer.group[0].role = GR_USER;
    set_topic(3, "observer");
    run_until([]() { return false; }, 1000);
    for (uint32_t i = 0; i < 3; ++i) {
        EXPECT_EQ(topic(i), "ours") << "member " << i;
    }
}

TEST_F(GroupTopic, IsNotReplacedByAnOutdatedOneAfterARestart)
{
    set_topic(0, "old");
    run_until([]() { return false; }, 3000);
    const GC_TopicInfo old_topic = chat(1).topic_info;
    std::array<uint8_t, SIGNATURE_SIZE> old_sig;
    memcpy(old_sig.data(), chat(1).topic_sig, old_sig.size());
    lock_topic(TOX_GROUP_TOPIC_LOCK_ENABLED);
    set_topic(0, "new");
    lock_topic(TOX_GROUP_TOPIC_LOCK_DISABLED);
    run_until([]() { return false; }, 15000);
    ASSERT_EQ(topic(1), "new");

    // Member 1 was offline during all that. The founder restarts and gets their topic first.
    chat(1).topic_info = old_topic;
    memcpy(chat(1).topic_sig, old_sig.data(), old_sig.size());
    chat(0).topic_prev_checksum = 0;
    chat(0).time_connected = mono_time_get(chat(0).mono_time);
    const std::vector<uint8_t> flags = {0, kGfTopic};
    EXPECT_TRUE(handle_gc_lossless_helper(toxes_[1]->m->group_handler, &chat(1),
        get_peer_number_of_enc_pk(&chat(1), chat(0).self_public_key.enc, true), flags.data(),
        flags.size(), GP_SYNC_REQUEST, nullptr));
    run_until([]() { return false; }, 1000);
    EXPECT_EQ(topic(0), "new");
}

TEST_F(GroupTopic, IsNotReplacedByThePreviousOneAfterTheFounderSignedItAgain)
{
    set_topic(1, "old");
    run_until([]() { return false; }, 3000);
    const GC_TopicInfo old_topic = chat(1).topic_info;
    std::array<uint8_t, SIGNATURE_SIZE> old_sig;
    memcpy(old_sig.data(), chat(1).topic_sig, old_sig.size());
    set_topic(3, "new");
    run_until([]() { return false; }, 3000);
    make_observer(3);
    ASSERT_EQ(topic(2), "new");

    // Member 1 missed the new topic and sends the old one.
    chat(1).topic_info = old_topic;
    memcpy(chat(1).topic_sig, old_sig.data(), old_sig.size());
    const std::vector<uint8_t> flags = {0, kGfTopic};
    for (const uint32_t i : {0u, 2u}) {
        EXPECT_TRUE(handle_gc_lossless_helper(toxes_[1]->m->group_handler, &chat(1),
            get_peer_number_of_enc_pk(&chat(1), chat(i).self_public_key.enc, true), flags.data(),
            flags.size(), GP_SYNC_REQUEST, nullptr));
    }
    run_until([]() { return false; }, 1000);
    EXPECT_EQ(topic(0), "new");
    EXPECT_EQ(topic(2), "new");
}

TEST_F(GroupTopic, IsReplacedIfAFormerModeratorSetIt)
{
    lock_topic(TOX_GROUP_TOPIC_LOCK_ENABLED);
    set_topic(0, "ours");
    run_until([]() { return false; }, 3000);
    // The founder doesn't know this topic. Member 2 got it before the demotion of member 1.
    GC_TopicInfo &info = chat(2).topic_info;
    ++info.topic[0];
    info.version += 5;
    ++info.checksum;
    memcpy(info.public_sig_key, chat(1).self_public_key.sig, SIG_PUBLIC_KEY_SIZE);
    ++chat(2).topic_sig[0];
    EXPECT_TRUE(run_until([&]() { return topic(2) == "ours"; }, 30000));
    EXPECT_EQ(topic(0), "ours");
}

TEST_F(GroupTopic, IsReplacedIfAnObserverSetIt)
{
    set_topic(1, "ours");
    make_observer(3);
    // They set it before they know that they're an observer.
    chat(3).group[0].role = GR_USER;
    set_topic(3, "theirs");
    EXPECT_TRUE(run_until([&]() { return topic(3) == "ours"; }, 30000));
    EXPECT_EQ(topic(0), "ours");
}

TEST_F(GroupTopic, IsSignedByTheFounderIfAnObserverSetIt)
{
    set_topic(3, "theirs");
    run_until([]() { return false; }, 3000);
    const GC_TopicInfo info = chat(0).topic_info;
    make_observer(3);

    // Another member missed it, and the founder gets the topic back from them.
    chat(0).topic_info = info;
    make_observer(2);
    EXPECT_EQ(topic(0), "theirs");
    for (uint32_t i = 0; i < 2; ++i) {
        EXPECT_EQ(0,
            std::memcmp(chat(i).topic_info.public_sig_key, chat(0).self_public_key.sig,
                SIG_PUBLIC_KEY_SIZE));
    }
}

}  // namespace
